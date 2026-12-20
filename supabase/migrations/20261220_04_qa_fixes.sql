-- QA fixes, 2026-12-20 (PR 55)
-- 1) Photo URLs: only our own storage photo paths are accepted. The old check only
--    looked at the start of the URL, so a hand-made URL with quotes or markup could be
--    saved through the API and break out of src="" in other people's Feed (script
--    injection; the web app now also filters these, this protects every client).
-- 2) A flight that someone reported could not be deleted by its owner (reports kept a
--    hard reference). Keep the report, drop the link.
-- 3) Notifications that no longer mean anything are removed: "liked your flight" after
--    an unlike, "wants to follow you" after the request is cancelled or answered, and
--    comment/mention notices for a deleted comment. Before, unliking and liking again
--    stacked duplicate notices, and a cancelled request still showed Accept.

alter table public.flights drop constraint if exists flights_image_url_storage;
alter table public.flights add constraint flights_image_url_storage check ((image_url is null or image_url ~ '^https://sqggnktltpodmytlvray\.supabase\.co/storage/v1/object/public/flight-images/[0-9a-f-]{36}/[0-9]+_[0-9a-f]{32}(_thumb)?\.jpg(\?t=[0-9]+)?$') and (thumb_url is null or thumb_url ~ '^https://sqggnktltpodmytlvray\.supabase\.co/storage/v1/object/public/flight-images/[0-9a-f-]{36}/[0-9]+_[0-9a-f]{32}(_thumb)?\.jpg(\?t=[0-9]+)?$'));
alter table public.profiles drop constraint if exists profiles_avatar_url_storage;
alter table public.profiles add constraint profiles_avatar_url_storage check (avatar_url is null or avatar_url ~ '^https://sqggnktltpodmytlvray\.supabase\.co/storage/v1/object/public/flight-images/[0-9a-f-]{36}/avatar\.jpg(\?v=[0-9]+)?$');
alter table public.reports drop constraint if exists reports_image_url_storage;
alter table public.reports add constraint reports_image_url_storage check (image_url is null or image_url ~ '^https://sqggnktltpodmytlvray\.supabase\.co/storage/v1/object/public/flight-images/[0-9a-f-]{36}/[0-9]+_[0-9a-f]{32}(_thumb)?\.jpg(\?t=[0-9]+)?$');

alter table public.reports drop constraint if exists reports_flight_id_fkey;
alter table public.reports add constraint reports_flight_id_fkey foreign key (flight_id) references public.flights(id) on delete set null;

create or replace function private.fd_cleanup_notifications() returns trigger language plpgsql security definer set search_path to '' as $$ begin if tg_table_name = 'flight_likes' then delete from public.notifications where type = 'like' and actor_id = old.user_id and flight_id = old.flight_id; elsif tg_table_name = 'follows' then if tg_op = 'DELETE' or new.status = 'accepted' then delete from public.notifications where type = 'follow_request' and actor_id = old.follower_id and user_id = old.following_id; end if; elsif tg_table_name = 'flight_comments' then delete from public.notifications where comment_id = old.id and type in ('comment', 'mention'); end if; return null; exception when others then raise warning 'fd_cleanup_notifications skipped: %', sqlerrm; return null; end $$;
revoke all on function private.fd_cleanup_notifications() from public;
drop trigger if exists fd_cleanup_like_notif on public.flight_likes;
create trigger fd_cleanup_like_notif after delete on public.flight_likes for each row execute function private.fd_cleanup_notifications();
drop trigger if exists fd_cleanup_follow_notif on public.follows;
create trigger fd_cleanup_follow_notif after delete or update of status on public.follows for each row execute function private.fd_cleanup_notifications();
drop trigger if exists fd_cleanup_comment_notif on public.flight_comments;
create trigger fd_cleanup_comment_notif after delete on public.flight_comments for each row execute function private.fd_cleanup_notifications();
