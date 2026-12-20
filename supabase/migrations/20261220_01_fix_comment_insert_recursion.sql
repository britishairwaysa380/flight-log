-- Fix: posting a comment failed with 42P17 "infinite recursion detected in
-- policy for relation flight_comments". The INSERT policy added in
-- 20261219_02 checked the reply's parent by selecting from flight_comments
-- inside flight_comments' own policy. Move that check into a SECURITY
-- DEFINER helper so the policy no longer reads its own table.

create or replace function public.fd_comment_parent_ok(p_parent uuid, p_flight bigint)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select p_parent is null
      or exists (select 1 from public.flight_comments pc
                  where pc.id = p_parent and pc.flight_id = p_flight);
$$;

revoke all on function public.fd_comment_parent_ok(uuid, bigint) from public, anon;
grant execute on function public.fd_comment_parent_ok(uuid, bigint) to authenticated;

drop policy if exists "Users can comment" on public.flight_comments;
create policy "Users can comment" on public.flight_comments
  for insert to authenticated
  with check (
    (select auth.uid()) = user_id
    and exists (select 1 from public.flights f where f.id = flight_comments.flight_id)
    and public.fd_comment_parent_ok(parent_comment_id, flight_id)
  );
