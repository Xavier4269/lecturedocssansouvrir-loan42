-- =============================================================================
-- Lectio (transcriptions) : ANONYMISATION (au lieu de la suppression) du compte d'une personne qui
-- a supprimé son compte sur le portail. Appliqué automatiquement au déploiement ; ré-exécutable.
--
-- Pourquoi : supprimer la ligne lectio.users déclenchait les liaisons ON DELETE (CASCADE sur
-- document_reads : l'historique des lectures disparaissait ; SET NULL sur documents.uploaded_by).
-- Le compte est désormais GARDÉ mais vidé de toute donnée personnelle : documents déposés et
-- historique des lectures restent rattachés à « Compte supprimé ».
-- Aucune donnée de cette application n'est soumise à une obligation légale de conservation.
-- Remplace lectio.effacer_compte_portail de 0005_effacement_portail.sql.
-- =============================================================================

create or replace function lectio.forbid_change() returns trigger
language plpgsql as $$
begin
  if tg_op = 'UPDATE' and tg_table_name in ('audit_log', 'data_history')
     and current_setting('app.effacement_rgpd', true) = 'on' then
    return new;
  end if;
  raise exception 'Table % en ajout seul : modification et suppression interdites', tg_table_name;
end $$;

create or replace function lectio.rgpd_garder(j jsonb, cles text[]) returns jsonb
language sql immutable set search_path = lectio, pg_catalog as $$
  select case when j is null or jsonb_typeof(j) <> 'object' then j
              else coalesce((select jsonb_object_agg(e.key, e.value) from jsonb_each(j) e where e.key = any(cles)), '{}'::jsonb) end
$$;

create or replace function lectio.anonymiser_compte(p_user bigint, p_origine text default 'portail') returns jsonb
language plpgsql set search_path = lectio, pg_catalog as $$
declare
  u           record;
  v_libelle   text := 'Compte supprimé #' || p_user;
  v_nom       text := 'Compte supprimé';
  v_email     text := 'supprime-' || p_user || '@compte-supprime.invalid';
  v_garder    text[] := array['id', 'role', 'active', 'created_at'];
begin
  select id, email, name into u from lectio.users where id = p_user for update;
  if not found or u.email = v_email then
    return jsonb_build_object('trouve', false);
  end if;
  perform set_config('app.effacement_rgpd', 'on', true);

  delete from lectio.rate_limits where strpos(key, u.email) > 0;
  delete from lectio.sessions where user_id = p_user;
  delete from lectio.user_tokens where user_id = p_user;

  -- Le compte reste (documents déposés, historique des lectures) sans aucune donnée personnelle
  update lectio.users
     set email = v_email, name = v_nom, password_hash = null, active = 0, totp_secret_enc = null,
         totp_enabled = 0, totp_last_step = 0, failed_logins = 0, locked_until = null,
         last_login_at = null, password_changed_at = null
   where id = p_user;

  -- Journaux : les lignes restent, l'identité est remplacée
  update lectio.audit_log set user_label = v_libelle, ip = null where user_id = p_user;
  update lectio.audit_log
     set details = replace(replace(details, u.email, v_email), to_json(u.name)::text, to_json(v_nom)::text)
   where details is not null and ((entity = 'user' and entity_id = p_user) or strpos(details, u.email) > 0);
  update lectio.data_history set app_user = v_libelle where app_user like '%#' || p_user or strpos(app_user, u.email) > 0;
  update lectio.data_history
     set old_data = lectio.rgpd_garder(old_data, v_garder), new_data = lectio.rgpd_garder(new_data, v_garder)
   where table_name = 'users' and row_id = p_user::text;
  if u.email !~ '["\\]' then
    update lectio.data_history
       set old_data = replace(replace(old_data::text, u.email, v_email), to_json(u.name)::text, to_json(v_nom)::text)::jsonb,
           new_data = replace(replace(new_data::text, u.email, v_email), to_json(u.name)::text, to_json(v_nom)::text)::jsonb
     where strpos(coalesce(old_data::text, '') || coalesce(new_data::text, ''), u.email) > 0
        or strpos(coalesce(old_data::text, '') || coalesce(new_data::text, ''), to_json(u.name)::text) > 0;
  end if;

  insert into lectio.audit_log (user_label, action, entity, entity_id, details)
  values ('RGPD', 'rgpd.anonymisation', 'user', p_user, json_build_object('origine', p_origine)::text);
  return jsonb_build_object('trouve', true, 'mode', 'anonymise');
end $$;

-- Appelée par src/lib/portal-deletions.ts pour les comptes supprimés sur le portail
create or replace function lectio.effacer_compte_portail(p_user bigint) returns jsonb
language sql set search_path = lectio, pg_catalog as $$ select lectio.anonymiser_compte(p_user, 'portail') $$;

do $$
begin
  if exists (select 1 from pg_roles where rolname = 'anon') then
    revoke execute on function lectio.anonymiser_compte(bigint, text), lectio.effacer_compte_portail(bigint),
      lectio.rgpd_garder(jsonb, text[]) from anon, authenticated, public;
  end if;
end $$;
