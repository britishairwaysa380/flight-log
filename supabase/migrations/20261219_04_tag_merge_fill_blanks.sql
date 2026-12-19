-- Tagging: match the tagged person's existing flight by day + route even when
-- the date text is written differently ("Mar 6, 2026" / "Mar 06, 2026" /
-- "2026-03-06"), and fill only the blank fields of their flight from the
-- tagger's flight. Fields that already hold a value are never overwritten.

create schema if not exists private;

-- Parse FlightDeck's text dates. Returns null for anything unrecognised.
create or replace function private.fd_flight_day(d text)
returns date
language plpgsql immutable set search_path = pg_catalog as $$
begin
  d := btrim(coalesce(d, ''));
  if d = '' then return null; end if;
  if d ~ '^\d{4}-\d{2}-\d{2}' then return substr(d, 1, 10)::date; end if;
  if d ~ '^[A-Za-z]{3,9}\.? \d{1,2},? \d{4}$' then
    return to_date(replace(replace(d, '.', ''), ',', ''), 'Mon DD YYYY');
  end if;
  return null;
exception when others then
  return null;
end $$;
revoke all on function private.fd_flight_day(text) from public, anon, authenticated;

-- Fill blanks on flight p_target from flight p_source. Text: null or ''.
-- Numbers: null or 0. Photo only when the target has none.
create or replace function private.fd_fill_blank_flight_fields(p_target bigint, p_source bigint, p_with_photo boolean)
returns void
language sql security definer set search_path = public as $$
  update public.flights t set
    airline = case when nullif(btrim(t.airline), '') is null then s.airline else t.airline end,
    fn      = case when nullif(btrim(t.fn), '')      is null then s.fn      else t.fn      end,
    ac      = case when nullif(btrim(t.ac), '')      is null then s.ac      else t.ac      end,
    acs     = case when nullif(btrim(t.acs), '')     is null then s.acs     else t.acs     end,
    mfr     = case when nullif(btrim(t.mfr), '')     is null then s.mfr     else t.mfr     end,
    reg     = case when nullif(btrim(t.reg), '')     is null then s.reg     else t.reg     end,
    h       = case when coalesce(t.h, 0) = 0  then s.h  else t.h  end,
    km      = case when coalesce(t.km, 0) = 0 then s.km else t.km end,
    image_url = case when p_with_photo and nullif(btrim(t.image_url), '') is null and nullif(btrim(s.image_url), '') is not null
                     then s.image_url else t.image_url end,
    thumb_url = case when p_with_photo and nullif(btrim(t.image_url), '') is null and nullif(btrim(s.image_url), '') is not null
                     then coalesce(s.thumb_url, s.image_url) else t.thumb_url end,
    has_image = case when p_with_photo and nullif(btrim(t.image_url), '') is null and nullif(btrim(s.image_url), '') is not null
                     then true else t.has_image end
  from public.flights s
  where t.id = p_target and s.id = p_source;
$$;
revoke all on function private.fd_fill_blank_flight_fields(bigint, bigint, boolean) from public, anon, authenticated;

create or replace function public.accept_flight_tag(p_tag_id uuid, p_share boolean default null)
returns bigint
language plpgsql security definer set search_path = public as $$
declare
  t public.flight_tags;
  f public.flights;
  me uuid := auth.uid();
  existing_id bigint;
  new_id bigint;
  next_n int;
  f_day date;
begin
  if me is null then raise exception 'Not signed in'; end if;
  select * into t from public.flight_tags where id = p_tag_id and tagged_user_id = me for update;
  if not found then raise exception 'Tag not found'; end if;
  if t.status = 'accepted' and t.copy_flight_id is not null then return t.copy_flight_id; end if;

  select * into f from public.flights where id = t.flight_id;
  if not found then raise exception 'Flight no longer exists'; end if;
  f_day := private.fd_flight_day(f.date);

  -- Same route and same day (exact text first, then the parsed day).
  if nullif(btrim(f.dep), '') is not null and nullif(btrim(f.arr), '') is not null then
    select id into existing_id from public.flights
     where user_id = me
       and upper(btrim(dep)) = upper(btrim(f.dep)) and upper(btrim(arr)) = upper(btrim(f.arr))
       and (date = f.date or (f_day is not null and private.fd_flight_day(date) = f_day))
     order by (date = f.date) desc, id
     limit 1;
  end if;

  if existing_id is not null then
    new_id := existing_id;
    perform private.fd_fill_blank_flight_fields(existing_id, f.id, true);
  else
    select coalesce(max(n),0) + 1 into next_n from public.flights where user_id = me;
    insert into public.flights(user_id, n, date, airline, fn, dep, arr, ac, acs, mfr, reg, h, km,
                               visibility, share_note, image_url, thumb_url, has_image)
    values (me, next_n, f.date, f.airline, f.fn, f.dep, f.arr, f.ac, f.acs, f.mfr, f.reg, f.h, f.km,
            case when p_share is null then f.visibility when p_share then 'public' else 'private' end,
            f.share_note, f.image_url, f.thumb_url, coalesce(f.has_image,false))
    returning id into new_id;
  end if;

  update public.flight_tags set status = 'accepted', copy_flight_id = new_id, responded_at = now()
   where id = t.id;

  delete from public.notifications
   where user_id = me and actor_id = t.owner_id and type = 'flight_tag' and flight_id = t.flight_id;
  insert into public.notifications(user_id, actor_id, type, flight_id)
  values (t.owner_id, me, 'tag_accepted', t.flight_id);

  return new_id;
end $$;
revoke all on function public.accept_flight_tag(uuid, boolean) from public, anon;
grant execute on function public.accept_flight_tag(uuid, boolean) to authenticated;

-- Apply the same fill-in to tags that were already linked to an existing flight
-- (no photo: those would need copying into the person's own folder).
do $$
declare r record;
begin
  for r in select copy_flight_id, flight_id from public.flight_tags
            where status = 'accepted' and copy_flight_id is not null loop
    perform private.fd_fill_blank_flight_fields(r.copy_flight_id, r.flight_id, false);
  end loop;
end $$;
