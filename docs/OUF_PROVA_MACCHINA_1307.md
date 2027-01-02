# Prova di installazione della macchina, task 1307

31 dicembre 2026. Base locale `fb61ca68`. Verifica offline con Python 3.12.14 su Windows.
Il banco simula identità e decisioni nel guest sintetico. La prova della macchina si ferma
all'installazione e ai rifiuti. La pratica e il lotto UDP richiedono il collaudo completo.

## Riproduzione e correzione

| Punto | Prima della correzione | Modifica e prova passata |
|---|---|---|
| 1 | Dopo AVVIO nessuna richiesta dal log. Il vecchio allineamento non emetteva le decisioni di ingresso. | `tests/integration/custode_macchina.py:161-204` usa il giornale e le ricevute A2. `scripts/a5/ingresso.py:513-609` verifica il token e gestisce pubblicazione e attivazione. `test_macchina_completa.py:739-805` riprende dopo la risposta persa, senza secondo POST di pubblicazione. Esclude distinta, identità, client, emittente o scope diversi. |
| 9 | Il guest passava `prova` senza ricevuta. Il percorso umano valeva una lettura incompleta. | `tests/integration/macchina_guest.py:634` seleziona `installazione`. `tools/collaudo/main.py:137-167` conserva le prove di rifiuto e dichiara il limite. `test_collaudo.py:260` distingue 0, 2, 3 e 75. Il modo completo senza ricevuta resta a 3. |
| 10 | La query del banco non conteneva il marker dei ruoli di salute. | `tools/collaudo/readers.py:134-141,173,229` lega la configurazione alla radice e alla distinta. Applica i predicati del sito sui grant e sulla vista. `test_collaudo.py:277` verifica SQL emesso e rifiuto della configurazione di un'altra generazione. |
| 11 | La readiness precedeva USR1 anche al ritorno da un riavvio con risposta persa. UDP aveva lo stesso difetto nel ripristino dopo la pausa. | `tests/integration/prova_percorso.py:1625-1690` e `prova_generale.py:925,1532` usano `Controller.open_gate`. `test_prova_percorso.py:424-498` copre ARMING, ARMED, applicazione ammessa, ripresa, CID, immagine, etichetta e file diversi. |
| Timer MCP | Il timer atteso da timers.target era a sua volta ordinato dopo il servizio di boot. | `tools/site_profile/recovery.py:259` rimuove il vincolo sul timer. `test_a5_human.py:578` verifica che il servizio conservi l'ordine e il timer resti abilitabile. |
| Listener | In ripresa il primo errore di certificato interrompeva il controllo TLS. | `scripts/a5/endpoints.py:23,258` riprova entro 60 secondi. `test_macchina_completa.py:591` verifica lo stesso contesto TLS e il rifiuto di certificato persistentemente errato o CID estraneo. |
| Collector | L'esito fallito del ciclo precedente fermava A5 prima del campione successivo. | `scripts/a5/services.py:279,320`, `endpoints.py:273-287` e `tools/site_profile/control.py:99` attendono entro 60 secondi. `test_macchina_completa.py:644` scarta il campione anteriore al guasto e rifiuta il fallimento persistente. |

I tempi di boot reali restano da osservare. La prova generale invoca direttamente
`install_operation` e salva `.approval` e `.receipt`. Non dispone degli stati pubblicati
da A2 che `identity.install_gate` richiede. Il banco verifica i propri documenti e usa
lo stesso controllore per osservare PID 1, salvare l'intento e rilasciare il gate.
La VM installata continua a usare l'identità A2. Sul sito reale le decisioni restano manuali.

## Verifiche da fare sulla macchina

1. Dopo AVVIO controllare i due voti, la decisione iniziale, la rimozione del callback e dello scope, la chiusura della sessione e la scheda PUBLISHED.
2. Dopo un taglio e un riavvio ordinato verificare il caricamento TLS, il campione etcd e un ciclo recente di manutenzione MCP. Verificare che systemd non scarti job.
3. Controllare che il collaudo della macchina esponga il limite con zero attese e zero letture incomplete. Sul banco verificare le ACL reali dopo salute e la ripresa di MCP, Onboarding e UDP. Per attestare la pratica usare `prova --ricevuta-percorso` con i dati della stessa generazione.

## Esecuzione locale

259 test distinti. Prima esecuzione estesa finale con 257 superati e due saltati.
Il caso Gateway saltato per assenza del checkout configurato è poi passato con
l'archivio Git locale di `c3d51177c302155c5d144b9533754a8241d06a95` indicato dalla distinta.
Restano 258 superati e un solo salto, `test_collaudo_prova.Common.test_only_private_configuration_is_inventoried`
per assenza dei permessi POSIX. La prova del lettore temporaneo distingue il descrittore anonimo
Linux dal file temporaneo sugli altri sistemi e verifica la pulizia dopo l'attesa.

Selezione unittest con `tests` e `tests/integration` sul percorso Python

- `test_macchina_completa.Custody`
- `test_a5_ingresso`
- `test_macchina_completa.Lab`
- `test_prova_percorso.PathTest`
- `test_collaudo.Audit`
- `test_a5_human.FirstSite`
- `test_prova_generale.SystemUnits`
- `test_prova_macchina.Scenario`
- `test_prova_sentinelle.IntegrationTests`
- `test_a5_services`
- `test_a5_consegna.Delivery.test_control_lifecycle`
- `test_collaudo_prova.Readers`
- `test_collaudo_prova.Common`
- `test_gateway_release.Phases.test_window_survives_a_restart_but_not_another_container`
- `test_gateway_release.Phases.test_local_refusal_reaches_machine_after_retry`
- `test_gateway_release.Phases.test_gateway_public_constant_and_unknown_exception`
- `test_gateway_release.Phases.test_local_public_reason`
- `test_gateway_release.Phases.test_window_gateway`

## Casi di tests/test_gateway_release.py non eseguiti

### Contract (18)

- `test_opening_waits_before_review_within_deadline`
- `test_only_declared_encrypted_path_accepts_opaque_readback`
- `test_differences_identify_array_indices_and_preserve_exact_limits`
- `test_declared_fields_are_required_and_arrays_are_exact`
- `test_admin_uses_only_scoped_paths_and_errors_are_public_codes`
- `test_admin_route_list_reads_complete_inventory_under_guard`
- `test_admin_route_list_requires_200_and_limits_response`
- `test_admin_route_list_rejects_malformed_or_incomplete_inventory`
- `test_workflow_summary_and_deploy_mandate_agree`
- `test_legacy_plan_summary_has_only_counts_before_approval`
- `test_malformed_changes_fail_before_publishing_approval`
- `test_contract_and_recursive_substitution`
- `test_integer_placeholders_for_upstream_ports`
- `test_rejects_malformed_or_unbound_package`
- `test_v2_bundle_binds_retirements_and_preserves_resources`
- `test_v2_bundle_rejects_malformed_retired`
- `test_v3_closed_bundle_manifest_and_retirements`
- `test_real_selector_runs_before_zip_download`

### PublishedGateway (14)

- `test_published_scopes_and_real_keycloak_fixture`
- `test_installer_inventory`
- `test_real_bundle_through_first_install`
- `test_internal_review_denials`
- `test_table_review_paths`
- `test_mcp_reject_cleartext`
- `test_published_reference_script`
- `test_reference_delivery`
- `test_selectors`
- `test_open_data_and_private_versions_fail_closed`
- `test_version_cannot_change_existing_grants`
- `test_unknown`
- `test_shared_upstream`
- `test_disabled`

### Phases (77)

- `test_d213_open_and_close`
- `test_d213_open_requires_current_proofs`
- `test_d213_projection_bound_before_write`
- `test_window_interruptions`
- `test_window_exact`
- `test_window_readback_extra_selector`
- `test_compensation_expiry`
- `test_recovery_after_partial_compensation`
- `test_window_expires_during_last_generation_check`
- `test_ordinary_projection_exact_at_plan_and_readback`
- `test_deadline_preserves_gateway_retry`
- `test_pending_held_resumes_only_with_same_review`
- `test_recovery_review_saved_before_pending`
- `test_lost_reply_after_held_resume_only_reads_receipt`
- `test_transient_compensation_resumes`
- `test_pending_held_replaced_twice_then_return_to_first_snapshot`
- `test_return_preview_exactly_matches_recovery_writes`
- `test_return_preview_skips_absent_and_unchanged_and_recreates_retired`
- `test_receipted_compensation_then_same_recovery`
- `test_reapplied_receipt_rejects_external_restore`
- `test_restored_parent_binds_new_update_time`
- `test_attempt_state_table`
- `test_window_and_recovery_cut_after_every_write`
- `test_held_replacement_rejects_drift_then_replans`
- `test_held_resume_checks_original_before_any_write`
- `test_recovery_restored_parent_allows_separate_plan`
- `test_pending_restored_receipt_closes_without_reapplying`
- `test_return_pending_held_rechecks_and_resumes`
- `test_pending_window_recovery`
- `test_d213_bootstrap`
- `test_plan_blocks_route_conflict_on_create`
- `test_plan_blocks_route_conflict_on_update_using_desired_selectors`
- `test_plan_accepts_disjoint_selectors_and_all_bundle_route_ids`
- `test_plan_treats_unrestricted_methods_and_hosts_as_all`
- `test_plan_reports_at_most_ten_route_conflict_pairs`
- `test_apply_blocks_route_added_after_plan_before_any_write`
- `test_return_restores_previous_route_without_reading_inventory`
- `test_v2_deletes_after_updates_and_return_restores_exact_body`
- `test_v2_absent_retirement_is_visible_and_never_written`
- `test_v2_plan_reports_retirements_in_summary_and_annotation`
- `test_v2_retirement_rejects_disjoint_selectors_and_different_vars`
- `test_v2_apply_rechecks_retirement_before_any_writes`
- `test_v2_keeps_conflict_for_undeclared_legacy_route`
- `test_v2_failed_second_delete_compensates_first_delete`
- `test_v2_requires_absence_after_delete_ack`
- `test_v2_pending_apply_resumes_after_delete_and_keeps_return_baseline`
- `test_v2_pending_return_redeletes_restored_route_on_recovery`
- `test_v2_plan_digest_matches_original_retirement_contract`
- `test_v3_delete_absent_annotation_and_exact_return`
- `test_v3_literal_match_each_key_and_absence`
- `test_v3_superseded_live_or_desired_and_undeclared_conflict`
- `test_v3_crash_boundaries_recover_first_snapshot`
- `test_v3_second_interruption_and_partial_return`
- `test_v3_compensates_lost_delete_response_and_preserves_occupied_id`
- `test_v3_interrupted_compensation_checks_package_and_generation`
- `test_upstream_map_form_keeps_addresses_private`
- `test_upstream_literals_and_external_resolution`
- `test_upstream_docker_ownership_and_semantic_reservation`
- `test_plan_changes_and_summary_show_only_changed_paths_in_bundle_order`
- `test_plan_digest_matches_original_snapshot_contract`
- `test_path_limit_and_quoted_keys_in_summary`
- `test_plugin_defaults_in_ack_and_get_and_replacement_of_old_fields`
- `test_failed_update_removes_additions_and_deletes_new_route_after_different_ack`
- `test_pending_legacy_snapshot_resumes_from_mixed_live_state`
- `test_second_recovery_returns_to_original_applied_parent`
- `test_delete_ack_does_not_prove_compensation_without_absence`
- `test_creation_with_nonconforming_put_response`
- `test_get_and_compensation_failures_retain_only_field_paths`
- `test_unreadable_get_records_no_response_or_exception_text`
- `test_pending_return_uses_release_snapshot`
- `test_dispatch_uses_ephemeral_token_for_plan_and_apply`
- `test_ingress_follows_reviewed_selectors_and_return`
- `test_apply_then_separately_reviewed_return`
- `test_wrong_approval_or_drift_causes_zero_writes`
- `test_failed_write_after_commit_restores_every_attempt_in_reverse`
- `test_foreign_state_is_preserved_and_unresolved_write_blocks_new_run`
- `test_return_rejects_changed_state_and_compensates_a_partial_return`
