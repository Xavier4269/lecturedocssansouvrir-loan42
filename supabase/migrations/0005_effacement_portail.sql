-- =============================================================================
-- Lectio (transcriptions) : effacement d'une personne qui a supprimé son compte sur le portail.
-- Appliqué automatiquement au déploiement (npm run migrate) ; ré-exécutable sans risque.
--
-- Le compte est supprimé avec ses sessions et ses lectures de documents ; les documents qu'il a
-- déposés appartiennent à l'organisation et restent (sans auteur). L'identité est retirée des
-- journaux (audit, historique). Appelée par src/lib/portal-deletions.ts.
-- =============================================================================

-- Journaux en ajout seul : seule l'anonymisation RGPD (effacer_compte_portail) peut y
-- remplacer une identité. La suppression de lignes reste interdite dans tous les cas.
create or replace function lectio.forbid_change() returns trigger
language plpgsql as $$
begin
  if tg_op = 'UPDATE' and tg_table_name in ('audit_log', 'data_history')
     and current_setting('app.effacement_rgpd', true) = 'on' then
    return new;
  end if;
  raise exception 'Table % en ajout seul : modification et suppression interdites', tg_table_name;
end $$;

-- Ne garde que certaines clés d'un objet JSON (historique d'un compte effacé)
create or replace function lectio.rgpd_garder(j jsonb, cles text[]) returns jsonb
language sql immutable set search_path = lectio, pg_catalog as $$
  select case when j is null or jsonb_typeof(j) <> 'object' then j
              else coalesce((select jsonb_object_agg(e.key, e.value) from jsonb_each(j) e where e.key = any(cles)), '{}'::jsonb) end
$$;

create or replace function lectio.effacer_compte_portail(p_user bigint) returns jsonb
language plpgsql set search_path = lectio, pg_catalog as $$
declare
  u           record;
  v_libelle   text := 'Compte supprimé #' || p_user;
  v_nom       text := 'Compte supprimé';
  v_email     text := 'supprime-' || p_user || '@compte-supprime.invalid';
  v_garder    text[] := array['id', 'role', 'active', 'totp_enabled', 'created_at'];
begin
  select id, email, name into u from lectio.users where id = p_user for update;
  if not found then
    return jsonb_build_object('trouve', false);
  end if;
  perform set_config('app.effacement_rgpd', 'on', true);

  delete from lectio.rate_limits where strpos(key, u.email) > 0;
  -- Le compte : sessions, jetons et lectures suivent ; ses documents restent
  delete from lectio.users where id = p_user;

  -- Journaux : les lignes restent, l'identité est remplacée
  update lectio.audit_log set user_label = v_libelle, ip = null where user_id = p_user;
  update lectio.audit_log
     set details = replace(replace(details, u.email, v_email), to_json(u.name)::text, to_json(v_nom)::text)
   where details is not null and ((entity = 'user' and entity_id = p_user) or strpos(details, u.email) > 0);
  update lectio.data_history set app_user = v_libelle where app_user like '%#' || p_user or strpos(app_user, u.email) > 0;
  update lectio.data_history set old_data = lectio.rgpd_garder(old_data, v_garder), new_data = lectio.rgpd_garder(new_data, v_garder)
   where table_name = 'users' and row_id = p_user::text;
  if u.email !~ '["\\]' then
    update lectio.data_history
       set old_data = replace(old_data::text, u.email, v_email)::jsonb,
           new_data = replace(new_data::text, u.email, v_email)::jsonb
     where strpos(coalesce(old_data::text, '') || coalesce(new_data::text, ''), u.email) > 0;
  end if;

  insert into lectio.audit_log (user_label, action, entity, entity_id, details)
  values ('Portail', 'rgpd.effacement_portail', 'user', p_user, '{"mode":"supprime"}');
  return jsonb_build_object('trouve', true, 'mode', 'supprime');
end $$;

do $$
begin
  if exists (select 1 from pg_roles where rolname = 'anon') then
    revoke execute on function lectio.effacer_compte_portail(bigint), lectio.rgpd_garder(jsonb, text[]) from anon, authenticated, public;
  end if;
end $$;
