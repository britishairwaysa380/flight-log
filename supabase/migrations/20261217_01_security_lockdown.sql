-- FlightDeck security lockdown, part 1 (safe with the old and new index.html)
-- Applied to live project sqggnktltpodmytlvray on 2026-12-17.

-- Helper: is the caller an admin? SECURITY DEFINER so policies on profiles can use it without recursion.
create or replace function public.is_admin()
returns boolean language sql stable security definer set search_path = ''
as $$ select coalesce((select p.is_admin from public.profiles p where p.id = auth.uid()), false) $$;
revoke all on function public.is_admin() from public;
grant execute on function public.is_admin() to anon, authenticated;

-- ── profiles ─────────────────────────────────────────────────────────
-- This policy let ANY role (even logged-out) update ANY profile. The service role bypasses RLS anyway.
drop policy if exists "Service role can update any profile" on public.profiles;

drop policy if exists "Users can update their own profile" on public.profiles;
create policy "Users can update their own profile" on public.profiles
  for update to authenticated using (auth.uid() = id) with check (auth.uid() = id);

drop policy if exists "Users can insert their own profile" on public.profiles;
create policy "Users can insert their own profile" on public.profiles
  for insert to authenticated with check (auth.uid() = id);

create policy "Admins can update any profile" on public.profiles
  for update to authenticated using (public.is_admin()) with check (public.is_admin());

-- Column guard: API users cannot touch privileged columns. Admins may change moderation columns only.
-- The paywall is gone, so every account is treated as 'pro' (keeps old cached clients from showing a paywall).
create or replace function public.protect_profile_columns()
returns trigger language plpgsql set search_path = ''
as $$
declare jwt_email text := auth.jwt() ->> 'email';
begin
  if current_user not in ('anon', 'authenticated') then
    return new;  -- service_role / postgres / dashboard
  end if;
  if tg_op = 'INSERT' then
    new.is_admin := false;
    new.subscription_tier := 'pro';
    new.subscription_expires_at := null;
    new.revenuecat_id := null;
    new.strikes := 0;
    new.strike_dates := '[]'::jsonb;
    new.account_status := 'active';
    new.flights_this_year := 0;
    new.email := jwt_email;
    new.created_at := now();
    return new;
  end if;
  -- UPDATE
  new.id := old.id;
  new.created_at := old.created_at;
  new.is_admin := old.is_admin;
  new.subscription_tier := old.subscription_tier;
  new.subscription_expires_at := old.subscription_expires_at;
  new.revenuecat_id := old.revenuecat_id;
  new.flights_this_year := old.flights_this_year;
  new.flights_year_reset := old.flights_year_reset;
  if new.email is distinct from old.email and new.email is distinct from jwt_email then
    new.email := old.email;
  end if;
  if not public.is_admin() then
    new.strikes := old.strikes;
    new.strike_dates := old.strike_dates;
    new.account_status := old.account_status;
  end if;
  return new;
end $$;

drop trigger if exists protect_profile_columns on public.profiles;
create trigger protect_profile_columns before insert or update on public.profiles
  for each row execute function public.protect_profile_columns();

alter table public.profiles alter column subscription_tier set default 'pro';

-- Username login without exposing the email column (column is hidden in part 2).
create or replace function public.login_email_for_username(p_username text)
returns text language sql stable security definer set search_path = ''
as $$ select p.email from public.profiles p where p.username = lower(p_username) limit 1 $$;
revoke all on function public.login_email_for_username(text) from public;
grant execute on function public.login_email_for_username(text) to anon, authenticated;

-- ── flights: admins moderate reported flights ────────────────────────
create policy "Admins can update any flight" on public.flights
  for update to authenticated using (public.is_admin()) with check (public.is_admin());

-- ── notifications: no spoofed senders ────────────────────────────────
drop policy if exists "Anyone can insert notifications" on public.notifications;
create policy "Users can send notifications as themselves" on public.notifications
  for insert to authenticated with check (actor_id = auth.uid());
drop policy if exists "Users can update own notifications" on public.notifications;
create policy "Users can update own notifications" on public.notifications
  for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);

-- ── follows ──────────────────────────────────────────────────────────
-- "viewable by everyone" exposed pending requests; the remaining SELECT policy still shows accepted follows.
drop policy if exists "Follows viewable by everyone" on public.follows;
-- Only follow a private account as 'pending'; 'accepted' straight away only for public accounts.
drop policy if exists "Users can insert follows" on public.follows;
drop policy if exists "Users can follow others" on public.follows;
create policy "Users can follow others" on public.follows
  for insert to authenticated with check (
    follower_id = auth.uid()
    and (status = 'pending'
         or exists (select 1 from public.profiles p where p.id = following_id and p.is_public))
  );
drop policy if exists "Users can update follows directed at them" on public.follows;
create policy "Users can update follows directed at them" on public.follows
  for update to authenticated using (following_id = auth.uid()) with check (following_id = auth.uid());

-- ── likes & comments: only on flights the caller can see ────────────
drop policy if exists "Likes viewable by everyone" on public.flight_likes;
create policy "Likes viewable on visible flights" on public.flight_likes
  for select using (exists (select 1 from public.flights f where f.id = flight_id));
drop policy if exists "Users can like flights" on public.flight_likes;
create policy "Users can like flights" on public.flight_likes
  for insert to authenticated with check (
    auth.uid() = user_id and exists (select 1 from public.flights f where f.id = flight_id));

drop policy if exists "Comments viewable by everyone" on public.flight_comments;
create policy "Comments viewable on visible flights" on public.flight_comments
  for select using (exists (select 1 from public.flights f where f.id = flight_id));
drop policy if exists "Users can comment" on public.flight_comments;
create policy "Users can comment" on public.flight_comments
  for insert to authenticated with check (
    auth.uid() = user_id and exists (select 1 from public.flights f where f.id = flight_id));

-- ── admin_metrics: admins only ──────────────────────────────────────
create or replace view public.admin_metrics as
 SELECT ( SELECT count(*) FROM public.profiles) AS total_users,
    ( SELECT count(*) FROM public.profiles WHERE profiles.created_at > (now() - '7 days'::interval)) AS new_users_7d,
    ( SELECT count(*) FROM public.profiles WHERE profiles.created_at > (now() - '30 days'::interval)) AS new_users_30d,
    ( SELECT count(*) FROM public.flights) AS total_flights,
    ( SELECT count(*) FROM public.flights WHERE flights.created_at > (now() - '7 days'::interval)) AS new_flights_7d,
    ( SELECT count(*) FROM public.flights WHERE flights.has_image = true) AS flights_with_photos,
    ( SELECT count(*) FROM public.follows WHERE follows.status = 'accepted'::text) AS total_follows,
    ( SELECT count(*) FROM public.flight_likes) AS total_likes,
    ( SELECT count(*) FROM public.flight_comments) AS total_comments,
    ( SELECT count(*) FROM public.reports WHERE reports.status = 'pending'::text) AS pending_reports,
    ( SELECT count(*) FROM public.profiles WHERE profiles.account_status = 'suspended'::text) AS suspended_accounts,
    ( SELECT count(*) FROM public.profiles WHERE profiles.is_public = true) AS public_accounts,
    ( SELECT count(*) FROM public.notifications WHERE notifications.created_at > (now() - '7 days'::interval)) AS notifs_7d
  WHERE public.is_admin();
revoke all on public.admin_metrics from anon;
revoke insert, update, delete, truncate on public.admin_metrics from authenticated;

-- ── deletion_requests: the app writes here but the table never existed ──
create table if not exists public.deletion_requests (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
  requested_at timestamptz not null default now(),
  status text not null default 'pending'
);
alter table public.deletion_requests enable row level security;
create policy "Users can request deletion of own account" on public.deletion_requests
  for insert to authenticated with check (user_id = auth.uid() and status = 'pending');
create policy "Users see own deletion requests; admins see all" on public.deletion_requests
  for select to authenticated using (user_id = auth.uid() or public.is_admin());
create policy "Admins can update deletion requests" on public.deletion_requests
  for update to authenticated using (public.is_admin()) with check (public.is_admin());

-- Paywall removed: everyone gets unlimited flights on old cached clients too.
update public.profiles set subscription_tier = 'pro' where subscription_tier is distinct from 'pro';
