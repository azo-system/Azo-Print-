-- V375 / Migration 040: Geraete-Bindung (Betrugsschutz)
-- Azo-Go 2027-01-01. Karten-Link allein reicht nicht mehr:
-- Nur das gebundene Geraet (Geraete-Geheimnis, serverseitig nur als
-- SHA-256-Hash) kann die Karte laden/nutzen. Home-Bildschirm-App wird
-- per einmaligem Pairing-Code aus dem gebundenen Browser gekoppelt.
-- Loeschen in der Kasse (deleted_at) oder Token-Rotation/Wiederherstellung
-- hebt die Bindung auf. staff_book_card wird NICHT angefasst.
begin;

alter table public.cards add column if not exists device_bound_at timestamptz;

create table if not exists public.card_device_bindings (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null,
  card_id uuid not null references public.cards(id) on delete cascade,
  device_hash text not null,
  kind text not null default 'browser',
  created_at timestamptz not null default now(),
  last_seen_at timestamptz not null default now(),
  unique (card_id, device_hash)
);
create index if not exists card_device_bindings_card_idx
  on public.card_device_bindings(card_id);
alter table public.card_device_bindings enable row level security;
revoke all on public.card_device_bindings from anon, authenticated;

create table if not exists public.card_home_pairing_codes (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null,
  card_id uuid not null references public.cards(id) on delete cascade,
  code_hash text not null unique,
  expires_at timestamptz not null,
  used_at timestamptz,
  created_at timestamptz not null default now()
);
create index if not exists card_home_pairing_codes_card_idx
  on public.card_home_pairing_codes(card_id);
alter table public.card_home_pairing_codes enable row level security;
revoke all on public.card_home_pairing_codes from anon, authenticated;

-- Geraete-Geheimnis kommt als Header x-azo-device (supabase-js global
-- headers). Rueckgabe nur der Hash, nie das Geheimnis speichern/loggen.
create or replace function public._azo_request_device_hash()
returns text language plpgsql stable security definer
set search_path to 'public','extensions' as $fn$
declare v_raw text; v_secret text;
begin
  begin
    v_raw := current_setting('request.headers', true);
    if v_raw is null or v_raw = '' then return null; end if;
    v_secret := (v_raw::jsonb) ->> 'x-azo-device';
  exception when others then return null;
  end;
  if v_secret is null or v_secret !~ '^[A-Za-z0-9_-]{32,128}$' then
    return null;
  end if;
  return encode(extensions.digest(v_secret,'sha256'),'hex');
end $fn$;
revoke all on function public._azo_request_device_hash() from public, anon, authenticated;

-- Harte Pruefung: gebundene Karte nur mit passendem Geraete-Hash.
-- Ungebundene Karte (noch kein V375-Laden) ist ueber Owner-RPCs gesperrt,
-- bis device_bind_card die Erst-Bindung gesetzt hat.
create or replace function public._azo_device_check(p_card_id uuid)
returns void language plpgsql security definer
set search_path to 'public','extensions' as $fn$
declare v_hash text;
begin
  v_hash := public._azo_request_device_hash();
  if v_hash is not null and exists (
       select 1 from public.card_device_bindings b
        where b.card_id = p_card_id and b.device_hash = v_hash) then
    begin
      update public.card_device_bindings set last_seen_at = now()
       where card_id = p_card_id and device_hash = v_hash
         and last_seen_at < now() - interval '1 hour';
    exception when others then null; -- Read-only-RPCs (z. B. Push-Status)
    end;
    return;
  end if;
  raise exception 'DEVICE_NOT_BOUND';
end $fn$;
revoke all on function public._azo_device_check(uuid) from public, anon, authenticated;

-- Bindung setzen/pruefen. Erst-Bindung: erstes Geraet mit gueltigem
-- Owner-Token. Weiteres Geraet (Home-App) nur mit einmaligem Pairing-Code.
create or replace function public.device_bind_card(
  p_tenant_slug text, p_card_number text, p_owner_token text,
  p_device_secret text, p_pairing_code text default '')
returns table(status text, card_number text)
language plpgsql security definer
set search_path to 'public','extensions' as $fn$
#variable_conflict use_column
declare v_tenant_id uuid; v_card public.cards%rowtype; v_hash text; v_n int;
begin
  if coalesce(p_device_secret,'') !~ '^[A-Za-z0-9_-]{32,128}$' then
    raise exception 'DEVICE_NOT_BOUND';
  end if;
  select id into v_tenant_id from public.tenants where slug = p_tenant_slug;
  if v_tenant_id is null then raise exception 'TENANT_NOT_FOUND'; end if;
  select * into v_card from public.cards c
   where c.tenant_id = v_tenant_id
     and c.card_number = lpad(regexp_replace(coalesce(p_card_number,''),'\D','','g'),4,'0')
     and c.deleted_at is null
     and c.owner_token_hash = encode(extensions.digest(coalesce(p_owner_token,''),'sha256'),'hex')
   for update;
  if v_card.id is null then raise exception 'INVALID_OWNER_TOKEN'; end if;
  v_hash := encode(extensions.digest(p_device_secret,'sha256'),'hex');
  if exists (select 1 from public.card_device_bindings b
              where b.card_id = v_card.id and b.device_hash = v_hash) then
    update public.card_device_bindings set last_seen_at = now()
     where card_id = v_card.id and device_hash = v_hash;
    return query select 'bound'::text, v_card.card_number::text; return;
  end if;
  select count(*) into v_n from public.card_device_bindings where card_id = v_card.id;
  if v_n = 0 then
    insert into public.card_device_bindings(tenant_id, card_id, device_hash, kind)
    values (v_tenant_id, v_card.id, v_hash, 'browser');
    update public.cards set device_bound_at = now() where id = v_card.id;
    return query select 'bound_first'::text, v_card.card_number::text; return;
  end if;
  if coalesce(trim(p_pairing_code),'') <> '' and v_n < 4 then
    update public.card_home_pairing_codes
       set used_at = now()
     where card_id = v_card.id and used_at is null and expires_at > now()
       and code_hash = encode(extensions.digest(trim(p_pairing_code),'sha256'),'hex');
    if found then
      insert into public.card_device_bindings(tenant_id, card_id, device_hash, kind)
      values (v_tenant_id, v_card.id, v_hash, 'home');
      return query select 'bound_home'::text, v_card.card_number::text; return;
    end if;
  end if;
  raise exception 'DEVICE_NOT_BOUND';
end $fn$;
revoke all on function public.device_bind_card(text,text,text,text,text) from public;
grant execute on function public.device_bind_card(text,text,text,text,text) to anon, authenticated;

-- Pairing-Code nur vom bereits gebundenen Geraet (Header muss passen).
create or replace function public.device_create_pairing_code(
  p_tenant_slug text, p_card_number text, p_owner_token text)
returns table(pairing_code text, expires_at timestamptz)
language plpgsql security definer
set search_path to 'public','extensions' as $fn$
#variable_conflict use_column
declare v_tenant_id uuid; v_card public.cards%rowtype; v_code text; v_exp timestamptz;
begin
  select id into v_tenant_id from public.tenants where slug = p_tenant_slug;
  if v_tenant_id is null then raise exception 'TENANT_NOT_FOUND'; end if;
  select * into v_card from public.cards c
   where c.tenant_id = v_tenant_id
     and c.card_number = lpad(regexp_replace(coalesce(p_card_number,''),'\D','','g'),4,'0')
     and c.deleted_at is null
     and c.owner_token_hash = encode(extensions.digest(coalesce(p_owner_token,''),'sha256'),'hex')
   limit 1;
  if v_card.id is null then raise exception 'INVALID_OWNER_TOKEN'; end if;
  perform public._azo_device_check(v_card.id);
  delete from public.card_home_pairing_codes
   where card_id = v_card.id and (used_at is not null or expires_at <= now());
  v_code := encode(extensions.gen_random_bytes(24),'hex');
  v_exp := now() + interval '7 days';
  insert into public.card_home_pairing_codes(tenant_id, card_id, code_hash, expires_at)
  values (v_tenant_id, v_card.id,
          encode(extensions.digest(v_code,'sha256'),'hex'), v_exp);
  return query select v_code, v_exp;
end $fn$;
revoke all on function public.device_create_pairing_code(text,text,text) from public;
grant execute on function public.device_create_pairing_code(text,text,text) to anon, authenticated;

-- Loeschen (Kasse/Kunde) oder Token-Wechsel (Recovery/Rotation) hebt
-- Bindung + Pairing-Codes auf. Erst danach ist der Weg frei.
create or replace function public._azo_device_binding_cleanup()
returns trigger language plpgsql security definer
set search_path to 'public','extensions' as $fn$
begin
  if (new.deleted_at is not null and old.deleted_at is null)
     or (new.owner_token_hash is distinct from old.owner_token_hash) then
    delete from public.card_device_bindings where card_id = new.id;
    delete from public.card_home_pairing_codes where card_id = new.id;
    new.device_bound_at := null;
  end if;
  return new;
end $fn$;
drop trigger if exists trg_azo_device_binding_cleanup on public.cards;
create trigger trg_azo_device_binding_cleanup
  before update on public.cards
  for each row execute function public._azo_device_binding_cleanup();

-- Zentrale Owner-Pruefung jetzt mit Geraete-Bindung.
create or replace function public._azo_card_by_token(
  p_tenant_slug text, p_card_number text, p_owner_token text)
returns cards language plpgsql security definer
set search_path to 'public','extensions' as $fn$
#variable_conflict use_column
declare v_tenant_id uuid; v_card public.cards%rowtype;
begin
  select id into v_tenant_id from public.tenants where slug = p_tenant_slug;
  if v_tenant_id is null then raise exception 'TENANT_NOT_FOUND'; end if;
  select * into v_card from public.cards c
   where c.tenant_id = v_tenant_id
     and c.card_number = lpad(regexp_replace(coalesce(p_card_number,''),'\D','','g'),4,'0')
     and c.deleted_at is null
     and c.owner_token_hash is not null
     and c.owner_token_hash = encode(extensions.digest(coalesce(p_owner_token,''),'sha256'),'hex')
   limit 1;
  if v_card.id is null then raise exception 'INVALID_OWNER_TOKEN'; end if;
  perform public._azo_device_check(v_card.id);
  return v_card;
end $fn$;

-- Push-Owner-Pruefung ebenfalls mit Geraete-Bindung.
create or replace function public._azo_push_card_by_token(
  p_tenant_slug text, p_card_number text, p_owner_token text)
returns table(tenant_id uuid, card_id uuid, card_number text, generation integer)
language plpgsql security definer
set search_path to 'public','extensions' as $fn$
#variable_conflict use_column
declare v_tenant_id uuid; v_no text; v_card_id uuid;
begin
  select t.id into v_tenant_id from public.tenants t where t.slug = p_tenant_slug;
  if v_tenant_id is null then raise exception 'TENANT_NOT_FOUND'; end if;
  v_no := lpad(regexp_replace(coalesce(p_card_number,''),'\D','','g'),4,'0');
  select c.id into v_card_id from public.cards c
   where c.tenant_id = v_tenant_id and c.card_number = v_no
     and c.deleted_at is null
     and c.owner_token_hash = encode(sha256(convert_to(coalesce(p_owner_token,''),'UTF8')),'hex')
   limit 1;
  if v_card_id is null then raise exception 'INVALID_OWNER_TOKEN'; end if;
  perform public._azo_device_check(v_card_id);
  return query
    select v_tenant_id, c.id, c.card_number::text, coalesce(c.generation,1)
      from public.cards c where c.id = v_card_id;
end $fn$;

-- Wallet-Sofort-Dispatch (Edge, ohne Geraete-Header) darf nur den Versand
-- anstossen, keine Daten lesen. Darum eigene Pruefung ohne Geraete-Check,
-- aber nur fuer diese eine Funktion und ohne Rueckgabe von Pass-URLs.
create or replace function public.wallet_dispatch_authorize_owner(
  p_tenant_slug text, p_card_number text, p_owner_token text)
returns table(tenant_slug text, card_id uuid, scope text)
language plpgsql security definer
set search_path to 'public','extensions' as $fn$
#variable_conflict use_column
declare v_tenant_id uuid; v_card_id uuid;
begin
  select id into v_tenant_id from public.tenants where slug = p_tenant_slug;
  if v_tenant_id is null then raise exception 'TENANT_NOT_FOUND'; end if;
  select c.id into v_card_id from public.cards c
   where c.tenant_id = v_tenant_id
     and c.card_number = lpad(regexp_replace(coalesce(p_card_number,''),'\D','','g'),4,'0')
     and c.deleted_at is null
     and c.owner_token_hash = encode(extensions.digest(coalesce(p_owner_token,''),'sha256'),'hex')
   limit 1;
  if v_card_id is null then raise exception 'INVALID_OWNER_TOKEN'; end if;
  return query select p_tenant_slug, v_card_id, 'card'::text;
end $fn$;

-- claim_or_load_card (Legacy-Laden) + update_card_holder_with_token:
-- Geraete-Check per gezieltem Einbau in die bestehende Definition,
-- damit keine andere Logik veraendert wird.
do $do$
declare v_def text; v_new text;
begin
  select pg_get_functiondef(p.oid) into v_def
    from pg_proc p join pg_namespace n on n.oid = p.pronamespace
   where n.nspname = 'public' and p.proname = 'claim_or_load_card';
  if v_def like '%_azo_device_check%' then
    raise notice 'claim_or_load_card already patched';
  else
    v_new := replace(v_def,
      'if v_card.id is null then raise exception ''INVALID_OWNER_TOKEN''; end if;',
      'if v_card.id is null then raise exception ''INVALID_OWNER_TOKEN''; end if; perform public._azo_device_check(v_card.id);');
    if v_new = v_def then raise exception 'PATCH_CLAIM_OR_LOAD_FAILED'; end if;
    execute v_new;
  end if;

  select pg_get_functiondef(p.oid) into v_def
    from pg_proc p join pg_namespace n on n.oid = p.pronamespace
   where n.nspname = 'public' and p.proname = 'update_card_holder_with_token';
  if v_def like '%_azo_device_check%' then
    raise notice 'update_card_holder_with_token already patched';
  else
    v_new := replace(v_def,
      'if v_card.id is null then raise exception ''INVALID_OWNER_TOKEN''; end if;',
      'if v_card.id is null then raise exception ''INVALID_OWNER_TOKEN''; end if; perform public._azo_device_check(v_card.id);');
    if v_new = v_def then raise exception 'PATCH_UPDATE_HOLDER_FAILED'; end if;
    execute v_new;
  end if;
end $do$;

commit;
