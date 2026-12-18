-- Flight tagging ("who flew with you"), like Instagram joint posts.
-- The flight owner tags followers who were on the same flight. Each tagged
-- person gets a notification and can accept (the flight is copied into their
-- own log/feed) or decline.

create table if not exists public.flight_tags (
  id             uuid primary key default gen_random_uuid(),
  flight_id      bigint not null references public.flights(id) on delete cascade,
  owner_id       uuid   not null references auth.users(id) on delete cascade,
  tagged_user_id uuid   not null references auth.users(id) on delete cascade,
  status         text   not null default 'pending' check (status in ('pending','accepted','declined')),
  copy_flight_id bigint references public.flights(id) on delete set null,
  created_at     timestamptz not null default now(),
  responded_at   timestamptz,
  unique (flight_id, tagged_user_id),
  check (owner_id <> tagged_user_id)
);
create index if not exists flight_tags_tagged_idx on public.flight_tags(tagged_user_id, status);
create index if not exists flight_tags_copy_idx on public.flight_tags(copy_flight_id);

alter table public.flight_tags enable row level security;

-- Owner and tagged person see their tags. Anyone who can see the original
-- flight (or the tagged person's copy) can see accepted tags, for "with @x".
create policy "View own or visible accepted tags" on public.flight_tags
  for select to authenticated using (
    owner_id = auth.uid() or tagged_user_id = auth.uid()
    or (status = 'accepted' and (
      exists (select 1 from public.flights f where f.id = flight_tags.flight_id)
      or exists (select 1 from public.flights f where f.id = flight_tags.copy_flight_id)
    ))
  );

-- Only tag your own flight, and only people who follow you.
create policy "Owner tags own flight for followers" on public.flight_tags
  for insert to authenticated with check (
    owner_id = auth.uid()
    and status = 'pending'
    and copy_flight_id is null
    and exists (select 1 from public.flights f where f.id = flight_tags.flight_id and f.user_id = auth.uid())
    and exists (select 1 from public.follows fo
                where fo.follower_id = flight_tags.tagged_user_id
                  and fo.following_id = auth.uid()
                  and coalesce(fo.status,'accepted') = 'accepted')
  );

-- Owner can untag; tagged person can remove themselves. No direct UPDATE:
-- accepting/declining goes through the RPCs below.
create policy "Owner or tagged person removes tag" on public.flight_tags
  for delete to authenticated using (owner_id = auth.uid() or tagged_user_id = auth.uid());

grant select, insert, delete on public.flight_tags to authenticated;

-- Notify the tagged person when tagged; clean up the notification on untag.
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
       and type = 'flight_tag' and flight_id = old.flight_id;
    return old;
  end if;
end $$;

drop trigger if exists flight_tags_notify_ins on public.flight_tags;
create trigger flight_tags_notify_ins after insert on public.flight_tags
  for each row execute function public.flight_tags_notify();
drop trigger if exists flight_tags_notify_del on public.flight_tags;
create trigger flight_tags_notify_del after delete on public.flight_tags
  for each row execute function public.flight_tags_notify();

-- Accept: copy the flight into the caller's log (or link an existing flight
-- with the same date and route), mark accepted, notify the owner.
-- Returns the caller's flight id.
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
begin
  if me is null then raise exception 'Not signed in'; end if;
  select * into t from public.flight_tags where id = p_tag_id and tagged_user_id = me for update;
  if not found then raise exception 'Tag not found'; end if;
  if t.status = 'accepted' and t.copy_flight_id is not null then return t.copy_flight_id; end if;

  select * into f from public.flights where id = t.flight_id;
  if not found then raise exception 'Flight no longer exists'; end if;

  select id into existing_id from public.flights
   where user_id = me and date = f.date and upper(dep) = upper(f.dep) and upper(arr) = upper(f.arr)
   order by id limit 1;

  if existing_id is not null then
    new_id := existing_id;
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

create or replace function public.decline_flight_tag(p_tag_id uuid)
returns void
language plpgsql security definer set search_path = public as $$
declare t public.flight_tags;
begin
  select * into t from public.flight_tags where id = p_tag_id and tagged_user_id = auth.uid() for update;
  if not found then raise exception 'Tag not found'; end if;
  update public.flight_tags set status = 'declined', responded_at = now() where id = t.id;
  delete from public.notifications
   where user_id = t.tagged_user_id and actor_id = t.owner_id and type = 'flight_tag' and flight_id = t.flight_id;
end $$;

revoke all on function public.accept_flight_tag(uuid, boolean) from public, anon;
revoke all on function public.decline_flight_tag(uuid) from public, anon;
revoke all on function public.flight_tags_notify() from public, anon, authenticated;
grant execute on function public.accept_flight_tag(uuid, boolean) to authenticated;
grant execute on function public.decline_flight_tag(uuid) to authenticated;

-- Pending tags for the signed-in user, with enough of the flight to decide
-- (the original may be private, so the tagged person can't read it directly).
create or replace function public.my_flight_tags(p_status text default 'pending')
returns table (tag_id uuid, flight_id bigint, owner_id uuid, status text, created_at timestamptz,
               date text, fn text, airline text, dep text, arr text, ac text, acs text, km integer, h numeric,
               share_note text, thumb_url text, image_url text)
language sql stable security definer set search_path = public as $$
  select t.id, t.flight_id, t.owner_id, t.status, t.created_at,
         f.date, f.fn, f.airline, f.dep, f.arr, f.ac, f.acs, f.km, f.h, f.share_note, f.thumb_url, f.image_url
    from public.flight_tags t join public.flights f on f.id = t.flight_id
   where t.tagged_user_id = auth.uid() and (p_status is null or t.status = p_status)
   order by t.created_at desc
$$;
revoke all on function public.my_flight_tags(text) from public, anon;
grant execute on function public.my_flight_tags(text) to authenticated;
