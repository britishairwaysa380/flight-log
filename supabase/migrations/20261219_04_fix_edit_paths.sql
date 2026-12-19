-- Fixes found while testing every edit path as real signed-in users (Dec 19 2026).

-- 1) Replies: check the parent comment without re-entering flight_comments RLS
--    (the part A policy caused "infinite recursion" on every comment).
create or replace function public.fd_comment_on_flight(p_comment uuid, p_flight bigint)
returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.flight_comments c where c.id = p_comment and c.flight_id = p_flight)
$$;
revoke all on function public.fd_comment_on_flight(uuid, bigint) from public, anon;
grant execute on function public.fd_comment_on_flight(uuid, bigint) to authenticated;

drop policy if exists "Users can comment" on public.flight_comments;
create policy "Users can comment" on public.flight_comments
  for insert to authenticated with check (
    (select auth.uid()) = user_id
    and exists (select 1 from public.flights f where f.id = flight_comments.flight_id)
    and (parent_comment_id is null or public.fd_comment_on_flight(parent_comment_id, flight_id))
  );

-- 2) Storage: allow replacing your own files (changing your profile photo re-uploads avatar.jpg).
drop policy if exists "Users update own images" on storage.objects;
create policy "Users update own images" on storage.objects
  for update to authenticated
  using (bucket_id = 'flight-images' and (storage.foldername(name))[1] = (select auth.uid())::text)
  with check (
    bucket_id = 'flight-images'
    and (storage.foldername(name))[1] = (select auth.uid())::text
    and name ~ ('^' || (select auth.uid())::text || '/([0-9]+_[0-9a-f]{32}(_thumb)?|avatar)\.jpg$')
  );

-- 3) A report must not block deleting a flight or an account.
alter table public.reports drop constraint if exists reports_flight_id_fkey,
  add constraint reports_flight_id_fkey foreign key (flight_id) references public.flights(id) on delete set null;
alter table public.reports drop constraint if exists reports_reporter_id_fkey,
  add constraint reports_reporter_id_fkey foreign key (reporter_id) references public.profiles(id) on delete cascade;
alter table public.reports drop constraint if exists reports_reported_user_id_fkey,
  add constraint reports_reported_user_id_fkey foreign key (reported_user_id) references public.profiles(id) on delete cascade;
