-- Security hardening, part B. Apply ONLY after the index.html from the same PR is live on GitHub Pages:
-- older pages still read these columns / call the old login function and would break.

begin;

-- 1) Old username lookup handed out anyone's email for their username. Replaced by
--    login_email_for_credentials (needs the right password).
drop function if exists public.login_email_for_username(text);

-- 2) Moderation and billing fields are no longer readable through the API. Your own come from
--    my_account(); admins use admin_user_flags().
revoke select (is_admin, strikes, strike_dates, account_status, subscription_tier, subscription_expires_at,
               flights_this_year, flights_year_reset)
  on public.profiles from anon, authenticated;

-- 3) Follow lists: signed-out visitors see none; a private account's list is visible only to
--    the people in it and to that account's accepted followers. Counts come from follow_counts().
create or replace function public.fd_can_see_follow_list(p_user uuid)
returns boolean language sql stable security definer set search_path = '' as $$
  select p_user = auth.uid()
      or exists (select 1 from public.profiles p where p.id = p_user and p.is_public)
      or exists (select 1 from public.follows f where f.follower_id = auth.uid()
                  and f.following_id = p_user and f.status = 'accepted')
$$;
revoke all on function public.fd_can_see_follow_list(uuid) from public, anon;
grant execute on function public.fd_can_see_follow_list(uuid) to authenticated;

drop policy if exists "Users can view follows" on public.follows;
create policy "Users can view follows" on public.follows
  for select to authenticated using (
    follower_id = (select auth.uid())
    or following_id = (select auth.uid())
    or (status = 'accepted'
        and (public.fd_can_see_follow_list(following_id) or public.fd_can_see_follow_list(follower_id)))
  );

-- 4) New uploads must use the unguessable photo names (or avatar.jpg).
drop policy if exists "Users upload own images" on storage.objects;
create policy "Users upload own images" on storage.objects
  for insert to authenticated
  with check (
    bucket_id = 'flight-images'
    and (storage.foldername(name))[1] = (select auth.uid())::text
    and name ~ ('^' || (select auth.uid())::text || '/([0-9]+_[0-9a-f]{32}(_thumb)?|avatar)\.jpg$')
  );

commit;
