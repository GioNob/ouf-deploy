-- Plugin privato del solo profilo sintetico. Non registra corpi o token.
local M = {version=0.1, priority=-20000, name="riprese", schema={type="object"}}
local function attivo()
    local f = assert(io.open("/tempo/guasto"))
    local cmd = f:read("*a")
    f:close()
    return cmd
end
function M.access(conf,ctx)
    local cmd = attivo()
    if ngx.var.uri == "/api/internal/v1/onboarding/lot-candidates/resolve" then
        ngx.req.read_body()
        local doc = require("cjson.safe").decode(ngx.req.get_body_data() or "")
        if doc and doc.contract == "ouf.lot-recheck.v1" and doc.scope and doc.scope.sourceId
            and doc.scope.tenant and doc.scope.bundleRef and doc.scope.typeCode and doc.scope.bundleVersion
            and doc.onboardingVersionId and doc.configurationHash and doc.configRevision and doc.bundleHash
            and doc.candidateHash and doc.publicationHash and doc.attestationRef and doc.effect then
            ngx.log(ngx.WARN, "D166 recheck ", doc.attestationRef, " ", doc.effect)
            ctx.d166_check = true
        end
    end
    if cmd == "503 "..ngx.var.uri.." PROMOTE" then
        ngx.req.read_body()
        local doc = require("cjson.safe").decode(ngx.req.get_body_data() or "")
        if doc and (doc.effect == "PROMOTE" or doc.operation == "PROMOTE") then
            cmd = "503 "..ngx.var.uri
        end
    end
    for _, code in ipairs({403,503}) do
        if cmd == code.." "..ngx.var.uri then
            ngx.log(ngx.WARN, "D166 rifiuto ", code, " ", ngx.var.uri)
            return code, {code="D166_UNAVAILABLE"}
        end
    end
end
function M.header_filter(conf,ctx)
    local cmd = attivo()
    local variante,uri = cmd:match("^([A-Z_]+) (.+)$")
    if ngx.status == 200 and variante and uri == ngx.var.uri
        and (ctx.d166_check or uri == "/api/internal/v1/onboarding/ingestion-decision") then
        ctx.d166_variant = variante
        ngx.header.content_length = nil
    end
    if ngx.status >= 200 and ngx.status < 300 and cmd == "perdi "..ngx.var.uri then
        ngx.log(ngx.WARN, "D166 risposta persa ", ngx.status, " ", ngx.var.uri)
        ngx.status = 502
        ngx.header.content_length = nil
        ctx.d166_lost = true
    end
end
function M.body_filter(conf,ctx)
    if ctx.d166_lost then ngx.arg[1] = nil end
    if ctx.d166_variant then
        local json = require("cjson.safe")
        ctx.d166_chunks = (ctx.d166_chunks or "") .. (ngx.arg[1] or "")
        if not ngx.arg[2] then ngx.arg[1] = nil; return end
        ngx.arg[1] = ctx.d166_chunks
        local doc = json.decode(ctx.d166_chunks)
        local v = ctx.d166_variant
        if not doc or doc.consentExpiresAt == nil then return end
        if v == "ABSENT" and doc.allowed == true then
            doc.consentExpiresAt = nil
        elseif doc.state == "APPROVED" and doc.proofRef and doc.request then
            if v == "EXPIRED" then
                doc.validUntil = math.floor(ngx.now()*1000)-1000
            else
                doc = {request=doc.request,state=v}
            end
        else
            return
        end
        ngx.arg[1] = assert(json.encode(doc))
        ngx.log(ngx.WARN, "D166 controprova ", v, " ", ngx.var.uri)
        return
    end
    if ctx.d166_check or (ngx.status == 403 and ngx.var.uri == "/api/internal/v2/onboarding/row-model/catalog-changed") then
        ctx.d166_data = ((ctx.d166_data or "") .. (ngx.arg[1] or "")):sub(1,65536)
        if ngx.arg[2] then
            local doc = require("cjson.safe").decode(ctx.d166_data)
            if doc and doc.state == "APPROVED" and doc.proofRef and doc.consentExpiresAt ~= nil then
                ngx.log(ngx.WARN, "D166 approvato ",doc.proofRef)
            elseif doc and doc.code == "SOURCE_ADMISSION_DENIED"
                and doc.capabilityId == "ouf.onboarding.row-model.invalidate"
                and (doc.reasonCode or doc.reason) then
                ngx.log(ngx.WARN, "D166 avviso ",doc.code," ",doc.capabilityId," ",doc.reasonCode or doc.reason,
                        " retry=",ngx.header["Retry-After"] or "")
            end
        end
    end
end
return M
