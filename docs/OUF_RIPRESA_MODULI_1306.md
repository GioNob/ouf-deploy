# Ripresa dei moduli D-213 dopo uno stacco

Task 1306 · 31 dicembre 2026 · base `fb61ca68236e73fc0c1b5972932a019102c0b03b`

Le prove girano su Python 3.12 in Windows, con file temporanei ed Engine simulato. Il controllore verifica l’identità e governa il riavvio. La pubblicazione resta in A2, con il piano, il run e le approvazioni originari. Le righe si riferiscono al worktree prima dell’unione.

## Esito delle prove offline

190 test superati. Il conteggio considera una volta sola ogni caso unittest, anche se ripetuto durante le correzioni. I sottocasi per ruolo e punto di stacco sono inclusi nel rispettivo test.

- 159 test della selezione qui sotto, eseguiti insieme nell’ultimo controllo con codice di uscita 0.
- 23 test della classe `test_interruption_matrix.InterruptionMatrix`, compresa la manutenzione D-213.
- 8 test Gateway elencati in fondo, con i nomi dei 106 esclusi. Per il publisher ho usato le sorgenti locali della versione prevista e PyYAML 6.0.2.

Selettori unittest del gruppo da 159, con `tests` nel percorso dei moduli Python.

- `test_a5_human.FirstSite`
- `test_a5_services.ManagedKeycloak`
- `test_a5_services.Services`
- `test_first_install_checks.FirstInstall`
- `test_module_resume.ModuleResume`
- `test_module_release_generation_install.FirstInstall`
- `test_module_install.InstallTest`
- `test_storage_generation.Generation.test_install_reader`
- `test_first_recovery.Recovery.test_a5_only_receipted_modules_before_boot`
- `test_first_recovery.Recovery.test_isolated_boot_archive_can_resolve_handoff`
- `test_first_recovery.Recovery.test_restart_after_module_witness_revalidates_plan_and_epoch`
- `test_first_recovery.Recovery.test_restart_witness_is_written_before_signal`
- `test_a5_consegna.LocalExecutor`
- `test_d213_pipeline.Pipeline.test_window_one_review_and_same_run_retry`
- `test_d213_pipeline.Pipeline.test_fresh_window_has_no_retirement_dependency`
- `test_interruption_matrix.CompletionPublication`

Il controllo `git -c core.whitespace=cr-at-eol diff --check` passa. Con l’impostazione predefinita Git segnala i ritorni a capo delle righe aggiunte al log e al registro JSON. Entrambi i file sono versionati in CRLF e conservano quel formato.

## Esito per punto di interruzione

### 2. Onboarding pubblicato, AVVIO assente — confermato

Prima della correzione [la prova](../tests/test_module_resume.py#L123) registrava zero avvii. A5 aspettava una testa Gateway e il riavviatore pretendeva APPLIED. La finestra era già passata ad AVVIO, che per THS ha bisogno di Onboarding vivo.

`scripts/a5/services.py:1061` seleziona il modulo. `tools/site_profile/recovery.py:140,168` verifica il file dell’ingresso pubblico sotto lock e ammette il caso solo con rotte vuote. `tools/platform_restart/identity.py:330,614` limita la deroga a Onboarding da una finestra D-213 verificata, senza testa né precedente pubblicazione. Il test ora vede un solo avvio e nessuna testa scritta. CID, immagine, comando, montaggi e ingresso alterati bloccano l’avvio. Una testa presente a null o PENDING rimane al percorso di ripresa Gateway.

### 3. Semantic riacceso — confermato

[La verifica prima di MCP e dell’apertura](../tests/test_first_install_checks.py#L119) falliva con `WORKER_PROOF_DRIFT` cambiando processo ed endpoint. `tools/privileged_executor/gateway_operation.py:326` ora usa `tools/module_release/install_operation.py:788`. Se il frame originale differisce servono il piano, la ricevuta, la provenienza CREATE, il frame stabile di `gate-run.json` e la ricevuta di riavvio per piano, CID, StartedAt e PID correnti. Un semplice intento di avvio vale solo per l’isolamento.

`tools/module_release/history.py:212` condivide con `install_gate` la verifica dei montaggi e delle reti. La prova passa con il nuovo endpoint e fallisce cambiando CID, immagine, comando, file, alias o rete, togliendo il testimone o cambiando PID. La sonda corrente resta obbligatoria. Il digest completo di CREATE, migrazione e rilascio del gate è invariato.

### 4. MCP con manutenzione già conclusa — confermato

[La prova](../tests/test_first_install_checks.py#L154) falliva con `WORKER_FRAME_DRIFT` prima di leggere la manutenzione conclusa. `tools/privileged_executor/module_operation.py:265` verifica il successo storico rispetto a CID, piano e frame della ricevuta. Verifica poi l’installazione corrente e la disponibilità. Il digest della prova rimane identico e non parte un altro exec. Con HTTP 503 l’apertura aspetta. Una prova alterata o mancante dopo `apply.result` resta bloccante. Il rilascio con `sameSchema` mantiene il controllo del frame completo.

### 7. READY nativo senza puntatore — confermato per i cinque moduli

[Dieci casi](../tests/test_module_resume.py#L144) non avviavano il modulo, sia prima sia dopo `apply.result`. Il rientro nello stesso run falliva con `GENERATION_CHANGED`. Anche la scrittura finale del puntatore richiedeva il vecchio frame.

- `tools/site_profile/window.py:22,48` e `scripts/a5/services.py:1061,1095` selezionano anche la ricevuta nativa della finestra attiva. In questa fase la finestra continua a chiedere la pubblicazione ad A2.
- `tools/platform_restart/identity.py:275,293` usa `classify`, `unpublished` e `preview` per verificare in lettura la pubblicazione attesa. Il controllore emette il testimone del riavvio. Fino alla prima pubblicazione di MCP la manutenzione può essere ancora da eseguire.
- `tools/module_release/install_operation.py:373,819` e `tools/privileged_executor/module_operation.py:98,449` ricontrollano la stessa installazione. A2 completa la pubblicazione senza ripetere CREATE, migrazione o segnale iniziale. La riparazione della pubblicazione richiede la disponibilità corrente anche quando il ramo nativo è già concluso.

Ora passa [la ripresa nativa](../tests/test_module_release_generation_install.py#L112) e passano [le pubblicazioni nello stesso run](../tests/test_first_install_checks.py#L242) per Semantic e MCP. Una discendenza errata, un esito conflittuale e gli indicatori di ritorno, ripristino o isolamento bloccano l’avvio. Prima di READY resta il percorso di isolamento del contenitore uscito in `tools/module_release/install_operation.py:831`.

### 8. PostgreSQL con IAM esterno — confermato

[La prova](../tests/test_a5_services.py#L579) arrivava direttamente al bootstrap con `existing-iam`. `scripts/a5/services.py:1040` ora verifica la ricevuta dell’istanza per entrambe le configurazioni e passa il CID a `Services.postgres` prima del bootstrap. Entrambe mostrano l’ordine atteso. Senza la ricevuta del piano non viene avviato alcun contenitore per nome. Restano i controlli di identità, protezioni e salute.

### Exec MCP scomparso — confermato

[La prova del 404](../tests/test_first_install_checks.py#L192) dava `ENGINE_REQUEST_FAILED` con lo stesso ID a ogni tentativo. [Lo stacco dopo l’uscita zero](../tests/test_first_install_checks.py#L171) faceva interrogare nuovamente Docker. `tools/privileged_executor/module_operation.py:311,337` ora registra subito l’uscita riuscita, poi verifica la disponibilità. Una prova valida viene riusata.

Se manca l’esito e il daemon non conosce più l’ID, A2 verifica il contenitore, la disponibilità, gli exec e i processi. Con un worker ancora attivo aspetta. Quando il worker è assente, conserva il tentativo come `.lost` e al rientro autorizza un ciclo periodico distinto. Solo un’uscita zero osservata consente di produrre la prova. Le due prove passano. Se lo stacco ha preceduto la registrazione dell’uscita, il contratto locale non permette di dedurre se il ciclo abbia già prodotto effetti. In quel caso si può avere un ciclo in più.

### Timer di manutenzione — confermato nel grafo delle dipendenze

[La prova sulle unità generate](../tests/test_a5_human.py#L578) trovava l’ordinamento dopo il servizio di avvio anche nel timer, che precede `timers.target` e quindi `basic.target`. `tools/site_profile/recovery.py:276` elimina quell’arco. Il servizio mantiene l’ordine dopo Docker e avvio della piattaforma. La prova passa e conserva attivazione e periodicità. L’eventuale eliminazione di un job da parte di systemd va osservata sulla VM.

## Verifiche sulla VM

1. Integrare le modifiche concorrenti e aggiornare i sigilli della consegna. Usare l’installazione di prova con i nuovi sorgenti A5, A2 e riavviatore. I sigilli e la distinta della prova generale sono rimasti invariati in questo task.
2. Con IAM esterno interrompere dopo `apply.result` di PostgreSQL. Verificare che il CID rimanga lo stesso, che l’istanza risulti sana prima del bootstrap e che le cinque ricevute siano coerenti.
3. Interrompere dopo `module-onboarding.installed` prima di AVVIO. Verificare ingresso inizialmente chiuso, partenza di Onboarding e AVVIO APPLIED. Ripetere dopo Semantic e MCP fino ad APERTO.
4. Per ciascun modulo provare gli stacchi subito dopo `receipt.json` e subito dopo `apply.result`. Confrontare prima e dopo run, CID, piano, immagine e ricevuta. Attendere la pubblicazione senza nuovi voti o nuove migrazioni. Provare anche un secondo stacco durante l’avvio governato.
5. Riavviare il daemon con un exec appena registrato e con un ciclo appena concluso. Verificare la risposta reale di `top`, l’assenza di sovrapposizioni e la prova finale. Al boot controllare l’assenza di cicli systemd, il timer attivo e una manutenzione recente conclusa con successo.

Restano tre osservazioni da tenere distinte da queste correzioni. In `scripts/a5/endpoints.py:258` l’errore TLS alla ripresa esce dall’attesa. In `scripts/a5/endpoints.py:279` e `scripts/a5/services.py:300` un precedente fallimento del collector può precedere la lettura del campione fresco. La frequenza dipende dai tempi reali. In `tools/privileged_executor/gateway_operation.py:778` il confronto include i digest grezzi. Una divergenza LIST/GET di APISIX richiede una misura sul servizio. Nessuna normalizzazione introdotta.

## Gateway

La selezione usa il publisher estratto localmente dal commit `c3d51177c302155c5d144b9533754a8241d06a95` della distinta, con amministrazione simulata. I nomi seguenti appartengono a `tests/test_gateway_release.py`.

### Eseguiti con esito positivo (8)

- `Contract.test_opening_waits_before_review_within_deadline`
- `Phases.test_d213_open_and_close`
- `Phases.test_d213_open_requires_current_proofs`
- `Phases.test_d213_bootstrap`
- `Phases.test_window_survives_a_restart_but_not_another_container`
- `Phases.test_window_gateway`
- `Phases.test_d213_projection_bound_before_write`
- `Phases.test_upstream_docker_ownership_and_semantic_reservation`

### Esclusi dalla selezione (106)

- `Contract.test_only_declared_encrypted_path_accepts_opaque_readback`
- `Contract.test_differences_identify_array_indices_and_preserve_exact_limits`
- `Contract.test_declared_fields_are_required_and_arrays_are_exact`
- `Contract.test_admin_uses_only_scoped_paths_and_errors_are_public_codes`
- `Contract.test_admin_route_list_reads_complete_inventory_under_guard`
- `Contract.test_admin_route_list_requires_200_and_limits_response`
- `Contract.test_admin_route_list_rejects_malformed_or_incomplete_inventory`
- `Contract.test_workflow_summary_and_deploy_mandate_agree`
- `Contract.test_legacy_plan_summary_has_only_counts_before_approval`
- `Contract.test_malformed_changes_fail_before_publishing_approval`
- `Contract.test_contract_and_recursive_substitution`
- `Contract.test_integer_placeholders_for_upstream_ports`
- `Contract.test_rejects_malformed_or_unbound_package`
- `Contract.test_v2_bundle_binds_retirements_and_preserves_resources`
- `Contract.test_v2_bundle_rejects_malformed_retired`
- `Contract.test_v3_closed_bundle_manifest_and_retirements`
- `Contract.test_real_selector_runs_before_zip_download`
- `PublishedGateway.test_published_scopes_and_real_keycloak_fixture`
- `PublishedGateway.test_installer_inventory`
- `PublishedGateway.test_real_bundle_through_first_install`
- `PublishedGateway.test_internal_review_denials`
- `PublishedGateway.test_table_review_paths`
- `PublishedGateway.test_mcp_reject_cleartext`
- `PublishedGateway.test_published_reference_script`
- `PublishedGateway.test_reference_delivery`
- `PublishedGateway.test_selectors`
- `PublishedGateway.test_open_data_and_private_versions_fail_closed`
- `PublishedGateway.test_version_cannot_change_existing_grants`
- `PublishedGateway.test_unknown`
- `PublishedGateway.test_shared_upstream`
- `PublishedGateway.test_disabled`
- `Phases.test_window_interruptions`
- `Phases.test_window_exact`
- `Phases.test_window_readback_extra_selector`
- `Phases.test_compensation_expiry`
- `Phases.test_recovery_after_partial_compensation`
- `Phases.test_window_expires_during_last_generation_check`
- `Phases.test_ordinary_projection_exact_at_plan_and_readback`
- `Phases.test_deadline_preserves_gateway_retry`
- `Phases.test_pending_held_resumes_only_with_same_review`
- `Phases.test_recovery_review_saved_before_pending`
- `Phases.test_lost_reply_after_held_resume_only_reads_receipt`
- `Phases.test_transient_compensation_resumes`
- `Phases.test_pending_held_replaced_twice_then_return_to_first_snapshot`
- `Phases.test_return_preview_exactly_matches_recovery_writes`
- `Phases.test_return_preview_skips_absent_and_unchanged_and_recreates_retired`
- `Phases.test_receipted_compensation_then_same_recovery`
- `Phases.test_reapplied_receipt_rejects_external_restore`
- `Phases.test_restored_parent_binds_new_update_time`
- `Phases.test_attempt_state_table`
- `Phases.test_window_and_recovery_cut_after_every_write`
- `Phases.test_held_replacement_rejects_drift_then_replans`
- `Phases.test_held_resume_checks_original_before_any_write`
- `Phases.test_recovery_restored_parent_allows_separate_plan`
- `Phases.test_pending_restored_receipt_closes_without_reapplying`
- `Phases.test_return_pending_held_rechecks_and_resumes`
- `Phases.test_pending_window_recovery`
- `Phases.test_plan_blocks_route_conflict_on_create`
- `Phases.test_plan_blocks_route_conflict_on_update_using_desired_selectors`
- `Phases.test_plan_accepts_disjoint_selectors_and_all_bundle_route_ids`
- `Phases.test_plan_treats_unrestricted_methods_and_hosts_as_all`
- `Phases.test_plan_reports_at_most_ten_route_conflict_pairs`
- `Phases.test_apply_blocks_route_added_after_plan_before_any_write`
- `Phases.test_return_restores_previous_route_without_reading_inventory`
- `Phases.test_v2_deletes_after_updates_and_return_restores_exact_body`
- `Phases.test_v2_absent_retirement_is_visible_and_never_written`
- `Phases.test_v2_plan_reports_retirements_in_summary_and_annotation`
- `Phases.test_v2_retirement_rejects_disjoint_selectors_and_different_vars`
- `Phases.test_v2_apply_rechecks_retirement_before_any_writes`
- `Phases.test_v2_keeps_conflict_for_undeclared_legacy_route`
- `Phases.test_v2_failed_second_delete_compensates_first_delete`
- `Phases.test_v2_requires_absence_after_delete_ack`
- `Phases.test_v2_pending_apply_resumes_after_delete_and_keeps_return_baseline`
- `Phases.test_v2_pending_return_redeletes_restored_route_on_recovery`
- `Phases.test_v2_plan_digest_matches_original_retirement_contract`
- `Phases.test_v3_delete_absent_annotation_and_exact_return`
- `Phases.test_v3_literal_match_each_key_and_absence`
- `Phases.test_v3_superseded_live_or_desired_and_undeclared_conflict`
- `Phases.test_v3_crash_boundaries_recover_first_snapshot`
- `Phases.test_v3_second_interruption_and_partial_return`
- `Phases.test_v3_compensates_lost_delete_response_and_preserves_occupied_id`
- `Phases.test_v3_interrupted_compensation_checks_package_and_generation`
- `Phases.test_upstream_map_form_keeps_addresses_private`
- `Phases.test_upstream_literals_and_external_resolution`
- `Phases.test_plan_changes_and_summary_show_only_changed_paths_in_bundle_order`
- `Phases.test_plan_digest_matches_original_snapshot_contract`
- `Phases.test_path_limit_and_quoted_keys_in_summary`
- `Phases.test_plugin_defaults_in_ack_and_get_and_replacement_of_old_fields`
- `Phases.test_failed_update_removes_additions_and_deletes_new_route_after_different_ack`
- `Phases.test_pending_legacy_snapshot_resumes_from_mixed_live_state`
- `Phases.test_second_recovery_returns_to_original_applied_parent`
- `Phases.test_delete_ack_does_not_prove_compensation_without_absence`
- `Phases.test_creation_with_nonconforming_put_response`
- `Phases.test_get_and_compensation_failures_retain_only_field_paths`
- `Phases.test_unreadable_get_records_no_response_or_exception_text`
- `Phases.test_pending_return_uses_release_snapshot`
- `Phases.test_dispatch_uses_ephemeral_token_for_plan_and_apply`
- `Phases.test_ingress_follows_reviewed_selectors_and_return`
- `Phases.test_apply_then_separately_reviewed_return`
- `Phases.test_wrong_approval_or_drift_causes_zero_writes`
- `Phases.test_local_refusal_reaches_machine_after_retry`
- `Phases.test_gateway_public_constant_and_unknown_exception`
- `Phases.test_local_public_reason`
- `Phases.test_failed_write_after_commit_restores_every_attempt_in_reverse`
- `Phases.test_foreign_state_is_preserved_and_unresolved_write_blocks_new_run`
- `Phases.test_return_rejects_changed_state_and_compensates_a_partial_return`
