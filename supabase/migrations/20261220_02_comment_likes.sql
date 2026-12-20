-- Comment likes: anyone signed in can like a comment they can see, and
-- unlike their own like. Comment authors could already delete their own
-- comments ("Users can delete own comments"); replies cascade.

create table if not exists public.flight_comment_likes (
  id uuid primary key default gen_random_uuid(),
  comment_id uuid not null references public.flight_comments(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  created_at timestamptz not null default now(),
  unique (comment_id, user_id)
);
create index if not exists flight_comment_likes_comment_idx on public.flight_comment_likes(comment_id);

alter table public.flight_comment_likes enable row level security;

revoke all on public.flight_comment_likes from public, anon, authenticated;
grant select, insert, delete on public.flight_comment_likes to authenticated;

-- Visible only when the comment itself is visible (flight_comments RLS
-- applies inside the subquery, which in turn follows flights RLS).
drop policy if exists "Comment likes viewable on visible comments" on public.flight_comment_likes;
create policy "Comment likes viewable on visible comments" on public.flight_comment_likes
  for select to authenticated
  using (exists (select 1 from public.flight_comments c where c.id = flight_comment_likes.comment_id));

drop policy if exists "Users can like comments" on public.flight_comment_likes;
create policy "Users can like comments" on public.flight_comment_likes
  for insert to authenticated
  with check (
    (select auth.uid()) = user_id
    and exists (select 1 from public.flight_comments c where c.id = flight_comment_likes.comment_id)
  );

drop policy if exists "Users can unlike comments" on public.flight_comment_likes;
create policy "Users can unlike comments" on public.flight_comment_likes
  for delete to authenticated
  using ((select auth.uid()) = user_id);

-- Tighten the existing delete policy to signed-in users (was role public).
drop policy if exists "Users can delete own comments" on public.flight_comments;
create policy "Users can delete own comments" on public.flight_comments
  for delete to authenticated
  using ((select auth.uid()) = user_id);
