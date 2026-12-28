-- Keeps flight lookups inside the free AeroDataBox plan (400 units a month, 2 per lookup): 190 per rolling 31 days for everyone, 15 a day per person.
-- Only the flight-lookup edge function (service_role) can call this. One statement per line for pasting from a phone.
create table if not exists private.flight_lookups (id bigint generated always as identity primary key, user_id uuid not null references auth.users(id) on delete cascade, at timestamptz not null default now());
create index if not exists flight_lookups_at on private.flight_lookups (at);
create index if not exists flight_lookups_user on private.flight_lookups (user_id, at);
alter table private.flight_lookups enable row level security;
revoke all on private.flight_lookups from public, anon, authenticated;
create or replace function public.fd_claim_flight_lookup(uid uuid) returns boolean language plpgsql security definer set search_path to '' as $$ begin perform pg_advisory_xact_lock(20261228); if (select count(*) from private.flight_lookups l where l.at > now() - interval '31 days') >= 190 then return false; end if; if (select count(*) from private.flight_lookups l where l.user_id = uid and l.at > now() - interval '1 day') >= 15 then return false; end if; insert into private.flight_lookups(user_id) values (uid); return true; end $$;
revoke all on function public.fd_claim_flight_lookup(uuid) from public, anon, authenticated;
grant execute on function public.fd_claim_flight_lookup(uuid) to service_role;
