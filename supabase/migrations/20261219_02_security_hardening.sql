-- Security hardening, part A (Dec 19 2026). Safe for the live app and the old Play Store build:
-- nothing here removes a column, table or function the current pages use.
-- Part B (20261219_03_*) removes the old pieces once the matching index.html is live.

begin;

-- 1) Table privileges: signed-out visitors can only read; nobody can TRUNCATE, add triggers
--    or reference tables through the API roles; reference tables are read-only for everyone.
revoke truncate, trigger, references on all tables in schema public from anon, authenticated;
alter default privileges for role postgres in schema public
  revoke truncate, trigger, references on tables from anon, authenticated;
revoke insert, update, delete on public.airports_db, public.airlines_db, public.aircraft_db, public.routes_db
  from anon, authenticated;
revoke insert, update, delete on public.flights, public.flight_comments, public.flight_likes, public.flight_tags,
  public.follows, public.notifications, public.reports, public.deletion_requests, public.profiles from anon;
revoke select on public.notifications, public.reports, public.deletion_requests, public.flight_tags from anon;

-- 2) Notifications: you can only notify someone about something you really did.
drop policy if exists "Users can send notifications as themselves" on public.notifications;
create policy "Users send notifications for real events" on public.notifications
  for insert to authenticated with check (
    actor_id = (select auth.uid())
    and user_id <> actor_id
    and (
      (type = 'like' and exists (
        select 1 from public.flight_likes l join public.flights f on f.id = l.flight_id
         where l.flight_id = notifications.flight_id and l.user_id = notifications.actor_id
           and f.user_id = notifications.user_id))
      or (type = 'comment' and exists (
        select 1 from public.flight_comments c join public.flights f on f.id = c.flight_id
         where c.flight_id = notifications.flight_id and c.user_id = notifications.actor_id
           and f.user_id = notifications.user_id))
      or (type = 'mention' and exists (
        select 1 from public.flight_comments c
         where c.flight_id = notifications.flight_id and c.user_id = notifications.actor_id))
      or (type = 'follow_request' and exists (
        select 1 from public.follows fo
         where fo.follower_id = notifications.actor_id and fo.following_id = notifications.user_id
           and fo.status = 'pending'))
      or (type = 'follow' and exists (
        select 1 from public.follows fo
         where fo.status = 'accepted'
           and ((fo.follower_id = notifications.actor_id and fo.following_id = notifications.user_id)
             or (fo.follower_id = notifications.user_id and fo.following_id = notifications.actor_id))))
      or (type = 'strike' and (select public.is_admin()))
    )
  );

-- 3) Follows: valid statuses only, no self-follows, and the person being followed can only
--    accept a request (not rewrite who follows them).
alter table public.follows
  add constraint follows_status_check check (status in ('pending', 'accepted')),
  add constraint follows_not_self check (follower_id <> following_id);

create or replace function public.follows_guard() returns trigger
language plpgsql set search_path = '' as $$
begin
  if current_user not in ('anon', 'authenticated') then return new; end if;
  if tg_op = 'INSERT' then
    new.created_at := now();
    return new;
  end if;
  new.id := old.id;
  new.follower_id := old.follower_id;
  new.following_id := old.following_id;
  new.created_at := old.created_at;
  if old.status = 'accepted' then new.status := 'accepted'; end if;
  return new;
end $$;
drop trigger if exists follows_guard on public.follows;
create trigger follows_guard before insert or update on public.follows
  for each row execute function public.follows_guard();

-- 4) Reports: always start as pending, only by signed-in users.
drop policy if exists "Users can insert reports" on public.reports;
create policy "Users can insert reports" on public.reports
  for insert to authenticated with check (reporter_id = (select auth.uid()) and status = 'pending');

-- 5) Sane sizes and values (stops junk / multi-megabyte rows). Existing data was checked.
alter table public.flights
  add constraint flights_visibility_check check (visibility in ('public', 'private')),
  add constraint flights_text_lengths check (
    coalesce(length(airline),0) <= 100 and coalesce(length(fn),0) <= 20 and coalesce(length(dep),0) <= 10
    and coalesce(length(arr),0) <= 10 and coalesce(length(ac),0) <= 100 and coalesce(length(acs),0) <= 40
    and coalesce(length(mfr),0) <= 60 and coalesce(length(reg),0) <= 20 and coalesce(length(date),0) <= 30
    and coalesce(length(comment),0) <= 2000 and coalesce(length(share_note),0) <= 2000
    and coalesce(length(image_url),0) <= 500 and coalesce(length(thumb_url),0) <= 500),
  add constraint flights_numbers_check check ((h is null or (h >= 0 and h <= 48)) and (km is null or (km >= 0 and km <= 25000)));

alter table public.profiles
  add constraint profiles_text_lengths check (
    coalesce(length(display_name),0) <= 60 and coalesce(length(bio),0) <= 500
    and coalesce(length(home_airport),0) <= 100 and coalesce(length(fav_plane),0) <= 100
    and coalesce(length(fav_airline),0) <= 100 and coalesce(length(color_theme),0) <= 30
    and coalesce(length(avatar_url),0) <= 500);

alter table public.flight_comments
  add constraint flight_comments_length check (length(content) between 1 and 1000);
alter table public.reports
  add constraint reports_reason_length check (coalesce(length(reason),0) <= 1000);

-- 6) Replies must belong to the same flight.
drop policy if exists "Users can comment" on public.flight_comments;
create policy "Users can comment" on public.flight_comments
  for insert to authenticated with check (
    (select auth.uid()) = user_id
    and exists (select 1 from public.flights f where f.id = flight_comments.flight_id)
    and (parent_comment_id is null or exists (
      select 1 from public.flight_comments pc
       where pc.id = flight_comments.parent_comment_id and pc.flight_id = flight_comments.flight_id))
  );

-- 7) Storage: nobody can list other people's photo folders any more. Photos still load from
--    their public links, which you only get by being allowed to read the flight.
drop policy if exists "Public read flight images" on storage.objects;
drop policy if exists "Users read own images" on storage.objects;
create policy "Users read own images" on storage.objects
  for select to authenticated
  using (bucket_id = 'flight-images' and (storage.foldername(name))[1] = (select auth.uid())::text);
drop policy if exists "Users upload own images" on storage.objects;
create policy "Users upload own images" on storage.objects
  for insert to authenticated
  with check (bucket_id = 'flight-images' and (storage.foldername(name))[1] = (select auth.uid())::text);
drop policy if exists "Users delete own images" on storage.objects;
create policy "Users delete own images" on storage.objects
  for delete to authenticated
  using (bucket_id = 'flight-images' and (storage.foldername(name))[1] = (select auth.uid())::text);

-- 8) Username sign-in without leaking emails: the email comes back only with the right password,
--    and 10 wrong tries lock username sign-in for that name for 15 minutes.
create schema if not exists private;
revoke all on schema private from public, anon, authenticated;
create table if not exists private.login_attempts (
  username text not null,
  attempted_at timestamptz not null default now()
);
create index if not exists login_attempts_username_idx on private.login_attempts (username, attempted_at);

create or replace function public.login_email_for_credentials(p_username text, p_password text)
returns text language plpgsql volatile security definer set search_path = '' as $$
declare
  u text := lower(btrim(coalesce(p_username, '')));
  v_email text;
  v_hash text;
  v_fails int;
begin
  if u = '' or length(u) > 30 or p_password is null or length(p_password) > 200 then return null; end if;
  delete from private.login_attempts where attempted_at < now() - interval '1 day';
  select count(*) into v_fails from private.login_attempts
   where username = u and attempted_at > now() - interval '15 minutes';
  if v_fails >= 10 then return null; end if;

  select au.email, au.encrypted_password into v_email, v_hash
    from public.profiles p join auth.users au on au.id = p.id
   where p.username = u;

  if v_hash is not null and v_hash <> '' and extensions.crypt(p_password, v_hash) = v_hash then
    delete from private.login_attempts where username = u;
    return v_email;
  end if;
  if v_hash is null or v_hash = '' then
    -- same work as a real check, so timing doesn't reveal whether the username exists
    perform extensions.crypt(p_password, extensions.gen_salt('bf', 10));
  end if;
  insert into private.login_attempts(username) values (u);
  return null;
end $$;
revoke all on function public.login_email_for_credentials(text, text) from public;
grant execute on function public.login_email_for_credentials(text, text) to anon, authenticated;

-- 9) RPCs the new page uses so moderation fields and private follow lists can be hidden in part B.
create or replace function public.my_account()
returns table(is_admin boolean, account_status text, strikes integer, strike_dates jsonb)
language sql stable security definer set search_path = '' as $$
  select p.is_admin, p.account_status, p.strikes, p.strike_dates
    from public.profiles p where p.id = auth.uid()
$$;
revoke all on function public.my_account() from public, anon;
grant execute on function public.my_account() to authenticated;

create or replace function public.admin_user_flags(p_ids uuid[])
returns table(id uuid, is_admin boolean, account_status text, strikes integer, strike_dates jsonb)
language sql stable security definer set search_path = '' as $$
  select p.id, p.is_admin, p.account_status, p.strikes, p.strike_dates
    from public.profiles p where public.is_admin() and p.id = any(p_ids)
$$;
revoke all on function public.admin_user_flags(uuid[]) from public, anon;
grant execute on function public.admin_user_flags(uuid[]) to authenticated;

create or replace function public.follow_counts(p_user uuid)
returns table(followers bigint, following bigint)
language sql stable security definer set search_path = '' as $$
  select (select count(*) from public.follows where following_id = p_user and status = 'accepted'),
         (select count(*) from public.follows where follower_id = p_user and status = 'accepted')
$$;
revoke all on function public.follow_counts(uuid) from public;
grant execute on function public.follow_counts(uuid) to anon, authenticated;

-- 10) Report admin policies use is_admin() instead of reading profiles.is_admin directly
--     (needed once that column is hidden in part B). Applied as its own migration.
drop policy if exists "Admin can delete reports" on public.reports;
drop policy if exists "Admin can read all reports" on public.reports;
drop policy if exists "Admin can update reports" on public.reports;
create policy "Admin can delete reports" on public.reports for delete to authenticated using ((select public.is_admin()));
create policy "Admin can read all reports" on public.reports for select to authenticated using ((select public.is_admin()));
create policy "Admin can update reports" on public.reports for update to authenticated using ((select public.is_admin())) with check ((select public.is_admin()));
drop policy if exists "Users can view own reports" on public.reports;
create policy "Users can view own reports" on public.reports for select to authenticated using (reporter_id = (select auth.uid()));

-- 11) One-off (done Dec 19 2026, not repeatable from this file): every existing flight photo was renamed
--     from <user>/<flight id>.jpg (guessable: user ids are public and flight ids count up) to
--     <user>/<flight id>_<32 random hex>.jpg, and flights/reports URLs updated, by the temporary edge
--     function photo-move-once using private.photo_moves + maint_photo_moves_pending/done.

commit;
