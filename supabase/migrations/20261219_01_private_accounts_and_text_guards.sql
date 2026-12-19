-- QA pass, Dec 19 2026. NOT applied to the live project yet: apply only after Jacob approves.
--
-- 1) Private accounts: today anyone (even signed out, with the public key from the page) can read every
--    flight whose visibility is 'public', including flights of private accounts they don't follow.
--    The app already hides those; this makes the database enforce the same rule:
--    you see a flight if it's yours, or it's public and the owner's account is public or you follow them.
-- 2) Text guards: block HTML tags in names, bios and flight text, and odd avatar values, as a backstop
--    for the client-side escaping added in the same PR. Existing data was checked: nothing violates these.

begin;

drop policy if exists "Users can view own flights" on public.flights;
drop policy if exists "Users can view public flights and own flights" on public.flights;

create policy "View own, followed or public-account flights" on public.flights
  for select using (
    user_id = (select auth.uid())
    or (select public.is_admin())
    or (
      visibility = 'public'
      and (
        exists (select 1 from public.profiles p where p.id = flights.user_id and p.is_public)
        or exists (
          select 1 from public.follows fo
          where fo.follower_id = (select auth.uid())
            and fo.following_id = flights.user_id
            and fo.status = 'accepted'
        )
      )
    )
  );

-- Likes and comments policies use EXISTS on flights, so they follow the new rule automatically.

alter table public.profiles
  add constraint profiles_username_format check (username is null or username ~ '^[a-z0-9._]{1,30}$'),
  add constraint profiles_text_no_html check (
    coalesce(display_name,'') !~ '<[a-zA-Z/!?]'
    and coalesce(bio,'') !~ '<[a-zA-Z/!?]'
    and coalesce(home_airport,'') !~ '<[a-zA-Z/!?]'
    and coalesce(fav_plane,'') !~ '<[a-zA-Z/!?]'
    and coalesce(fav_airline,'') !~ '<[a-zA-Z/!?]'
  ),
  add constraint profiles_avatar_color_hex check (avatar_color is null or avatar_color ~ '^#[0-9a-fA-F]{3,8}$'),
  add constraint profiles_avatar_url_storage check (
    avatar_url is null or avatar_url like 'https://sqggnktltpodmytlvray.supabase.co/storage/v1/object/public/%'
  );

alter table public.flights
  add constraint flights_text_no_html check (
    concat_ws(' ', airline, fn, dep, arr, ac, acs, mfr, reg, comment, share_note, date) !~ '<[a-zA-Z/!?]'
  ),
  add constraint flights_image_url_storage check (
    (image_url is null or image_url like 'https://sqggnktltpodmytlvray.supabase.co/storage/v1/object/public/%')
    and (thumb_url is null or thumb_url like 'https://sqggnktltpodmytlvray.supabase.co/storage/v1/object/public/%')
  );

alter table public.flight_comments
  add constraint flight_comments_no_html check (content !~ '<[a-zA-Z/!?]');

commit;
