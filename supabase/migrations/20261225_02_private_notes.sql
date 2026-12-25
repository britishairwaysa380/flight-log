-- Private notes: followers could read flights.comment through the API. Notes move to flight_notes, readable only by the flight's owner.
-- Run AFTER the app version that reads flight_notes is live. One statement per line for pasting from a phone.
-- The app keeps writing flights.comment; the trigger moves the text and always leaves that column empty. A blank never deletes a note (older app copies send blanks because they can't see notes); clearing one is a delete on flight_notes.
-- On insert the trigger never touches a flight id that already exists, so an ignored duplicate insert can't overwrite someone else's note.
create table public.flight_notes (flight_id bigint primary key references public.flights(id) on delete cascade deferrable initially deferred, comment text not null check (length(comment) <= 2000 and comment !~ '<[a-zA-Z/!?]'));
alter table public.flight_notes enable row level security;
revoke all on public.flight_notes from public, anon, authenticated;
grant select, delete on public.flight_notes to authenticated;
create policy "Owner reads own notes" on public.flight_notes for select to authenticated using (exists (select 1 from public.flights f where f.id = flight_notes.flight_id and f.user_id = (select auth.uid())));
create policy "Owner deletes own notes" on public.flight_notes for delete to authenticated using (exists (select 1 from public.flights f where f.id = flight_notes.flight_id and f.user_id = (select auth.uid())));
create function private.fd_move_flight_note() returns trigger language plpgsql security definer set search_path to '' as $$ begin if nullif(btrim(new.comment), '') is not null then if tg_op = 'UPDATE' then insert into public.flight_notes(flight_id, comment) values (new.id, new.comment) on conflict (flight_id) do update set comment = excluded.comment; elsif not exists (select 1 from public.flights f where f.id = new.id) then insert into public.flight_notes(flight_id, comment) values (new.id, new.comment) on conflict (flight_id) do nothing; end if; end if; new.comment := null; return new; end $$;
revoke all on function private.fd_move_flight_note() from public, anon, authenticated;
insert into public.flight_notes(flight_id, comment) select id, comment from public.flights where nullif(btrim(comment), '') is not null;
update public.flights set comment = null where comment is not null;
create trigger flights_move_note before insert or update on public.flights for each row execute function private.fd_move_flight_note();
