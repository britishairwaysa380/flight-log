-- Followers only: the "Public account" setting is gone. A flight can be read by its
-- owner, admins and accepted followers, and every follow starts as a request.
-- One statement per line so it can be pasted into the dashboard SQL editor from a phone.
-- profiles.is_public stays (older copies of the app still select it) but nothing reads it any more.
alter policy "View own, followed or public-account flights" on public.flights using ((user_id = (select auth.uid())) or (select public.is_admin()) or (visibility = 'public' and exists (select 1 from public.follows fo where fo.follower_id = (select auth.uid()) and fo.following_id = flights.user_id and fo.status = 'accepted')));
alter policy "View own, followed or public-account flights" on public.flights rename to "View own or followed flights";
alter policy "Users can follow others" on public.follows with check (follower_id = auth.uid() and status = 'pending');
create or replace function public.fd_can_see_follow_list(p_user uuid) returns boolean language sql stable security definer set search_path to '' as $$ select p_user = auth.uid() or exists (select 1 from public.follows f where f.follower_id = auth.uid() and f.following_id = p_user and f.status = 'accepted') $$;
update public.profiles set is_public = false where is_public;
