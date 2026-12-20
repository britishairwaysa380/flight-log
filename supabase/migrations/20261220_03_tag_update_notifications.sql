-- Tagged flights: when the owner edits a flight they tagged people on, each
-- person who added it to their log gets a "flight_updated" notification that
-- names what changed. Tapping it fills blanks in their copy and asks before
-- replacing anything they set themselves (that part is client-side: they own
-- their copy, so they update it with their normal flights UPDATE rights).

-- Which fields changed, as a comma list of keys (date,airline,fn,dep,arr,ac,acs,mfr,reg,h,km,photo).
alter table public.notifications add column if not exists detail text;
alter table public.notifications drop constraint if exists notifications_detail_len;
alter table public.notifications add constraint notifications_detail_len check (detail is null or length(detail) <= 200);

create or replace function public.flights_notify_tag_update() returns trigger
language plpgsql security definer set search_path = public as $$
declare
  keys text[] := '{}';
  t record;
  c public.flights;
  differs text[];
  prev text;
  merged text[];
  dn date;
  dc date;
begin
  -- Never let a notification problem block saving the flight.
  begin
    if nullif(btrim(new.date), '') is distinct from nullif(btrim(old.date), '') then keys := array_append(keys, 'date'); end if;
    if nullif(btrim(new.airline), '') is distinct from nullif(btrim(old.airline), '') then keys := array_append(keys, 'airline'); end if;
    if upper(nullif(btrim(new.fn), '')) is distinct from upper(nullif(btrim(old.fn), '')) then keys := array_append(keys, 'fn'); end if;
    if upper(nullif(btrim(new.dep), '')) is distinct from upper(nullif(btrim(old.dep), '')) then keys := array_append(keys, 'dep'); end if;
    if upper(nullif(btrim(new.arr), '')) is distinct from upper(nullif(btrim(old.arr), '')) then keys := array_append(keys, 'arr'); end if;
    if nullif(btrim(new.ac), '') is distinct from nullif(btrim(old.ac), '') then keys := array_append(keys, 'ac'); end if;
    if nullif(btrim(new.acs), '') is distinct from nullif(btrim(old.acs), '') then keys := array_append(keys, 'acs'); end if;
    if nullif(btrim(new.mfr), '') is distinct from nullif(btrim(old.mfr), '') then keys := array_append(keys, 'mfr'); end if;
    if upper(nullif(btrim(new.reg), '')) is distinct from upper(nullif(btrim(old.reg), '')) then keys := array_append(keys, 'reg'); end if;
    if nullif(new.h, 0) is distinct from nullif(old.h, 0) then keys := array_append(keys, 'h'); end if;
    if nullif(new.km, 0) is distinct from nullif(old.km, 0) then keys := array_append(keys, 'km'); end if;
    if nullif(btrim(new.image_url), '') is not null
       and split_part(new.image_url, '?', 1) is distinct from split_part(coalesce(old.image_url, ''), '?', 1) then
      keys := array_append(keys, 'photo');
    end if;
    if cardinality(keys) = 0 then return new; end if;

    dn := null;
    begin
      if btrim(new.date) ~ '^\d{4}-\d{2}-\d{2}' then dn := substr(btrim(new.date), 1, 10)::date;
      elsif btrim(new.date) ~ '^[A-Za-z]{3,9}\.? \d{1,2},? \d{4}$' then dn := to_date(replace(replace(btrim(new.date), '.', ''), ',', ''), 'Mon DD YYYY');
      end if;
    exception when others then dn := null;
    end;

    for t in select tagged_user_id, copy_flight_id from public.flight_tags
              where flight_id = new.id and status = 'accepted' and copy_flight_id is not null loop
      select * into c from public.flights where id = t.copy_flight_id and user_id = t.tagged_user_id;
      if not found then continue; end if;
      dc := null;
      begin
        if btrim(c.date) ~ '^\d{4}-\d{2}-\d{2}' then dc := substr(btrim(c.date), 1, 10)::date;
        elsif btrim(c.date) ~ '^[A-Za-z]{3,9}\.? \d{1,2},? \d{4}$' then dc := to_date(replace(replace(btrim(c.date), '.', ''), ',', ''), 'Mon DD YYYY');
        end if;
      exception when others then dc := null;
      end;
      differs := array(select k from unnest(keys) k where case k
        when 'date'    then case when dn is not null and dc is not null then dn <> dc
                             else nullif(btrim(c.date), '') is distinct from nullif(btrim(new.date), '') end
        when 'airline' then nullif(btrim(c.airline), '') is distinct from nullif(btrim(new.airline), '')
        when 'fn'      then upper(nullif(btrim(c.fn), '')) is distinct from upper(nullif(btrim(new.fn), ''))
        when 'dep'     then upper(nullif(btrim(c.dep), '')) is distinct from upper(nullif(btrim(new.dep), ''))
        when 'arr'     then upper(nullif(btrim(c.arr), '')) is distinct from upper(nullif(btrim(new.arr), ''))
        when 'ac'      then nullif(btrim(c.ac), '') is distinct from nullif(btrim(new.ac), '')
        when 'acs'     then nullif(btrim(c.acs), '') is distinct from nullif(btrim(new.acs), '')
        when 'mfr'     then nullif(btrim(c.mfr), '') is distinct from nullif(btrim(new.mfr), '')
        when 'reg'     then upper(nullif(btrim(c.reg), '')) is distinct from upper(nullif(btrim(new.reg), ''))
        when 'h'       then nullif(c.h, 0) is distinct from nullif(new.h, 0)
        when 'km'      then nullif(c.km, 0) is distinct from nullif(new.km, 0)
        when 'photo'   then true
        else false end);
      if cardinality(differs) = 0 then continue; end if;

      prev := null;
      select detail into prev from public.notifications
       where user_id = t.tagged_user_id and actor_id = new.user_id and type = 'flight_updated'
         and flight_id = new.id and not coalesce(read, false)
       order by created_at desc limit 1;
      merged := array(select distinct k from unnest(differs || string_to_array(coalesce(prev, ''), ',')) k where k <> '');
      delete from public.notifications
       where user_id = t.tagged_user_id and actor_id = new.user_id and type = 'flight_updated' and flight_id = new.id;
      insert into public.notifications(user_id, actor_id, type, flight_id, detail)
      values (t.tagged_user_id, new.user_id, 'flight_updated', new.id, array_to_string(merged, ','));
    end loop;
  exception when others then
    raise warning 'flights_notify_tag_update skipped: %', sqlerrm;
  end;
  return new;
end $$;
revoke all on function public.flights_notify_tag_update() from public, anon, authenticated;

drop trigger if exists flights_notify_tag_update on public.flights;
create trigger flights_notify_tag_update after update on public.flights
  for each row execute function public.flights_notify_tag_update();

-- The tagger's current details for flights the caller accepted a tag on
-- (the original may be private, so the tagged person can't read it directly).
create or replace function public.my_tag_sources(p_flight_ids bigint[])
returns table (tag_id uuid, flight_id bigint, owner_id uuid, copy_flight_id bigint,
               date text, airline text, fn text, dep text, arr text, ac text, acs text, mfr text, reg text,
               h numeric, km integer, image_url text, thumb_url text)
language sql stable security definer set search_path = public as $$
  select t.id, t.flight_id, t.owner_id, t.copy_flight_id,
         f.date, f.airline, f.fn, f.dep, f.arr, f.ac, f.acs, f.mfr, f.reg, f.h, f.km, f.image_url, f.thumb_url
    from public.flight_tags t join public.flights f on f.id = t.flight_id
   where t.tagged_user_id = auth.uid() and t.status = 'accepted' and t.flight_id = any(p_flight_ids)
$$;
revoke all on function public.my_tag_sources(bigint[]) from public, anon;
grant execute on function public.my_tag_sources(bigint[]) to authenticated;

-- Untagging also clears any "updated" notifications for that flight.
create or replace function public.flight_tags_notify() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if tg_op = 'INSERT' then
    insert into public.notifications(user_id, actor_id, type, flight_id)
    values (new.tagged_user_id, new.owner_id, 'flight_tag', new.flight_id);
    return new;
  else
    delete from public.notifications
     where user_id = old.tagged_user_id and actor_id = old.owner_id
       and type in ('flight_tag', 'flight_updated') and flight_id = old.flight_id;
    return old;
  end if;
end $$;
revoke all on function public.flight_tags_notify() from public, anon, authenticated;
