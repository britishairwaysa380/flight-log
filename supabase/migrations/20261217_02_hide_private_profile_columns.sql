-- FlightDeck security lockdown, part 2.
-- Apply ONLY after the new index.html (which no longer uses select('*') on profiles) is live,
-- otherwise the old page breaks when it loads profiles.
-- Hides email and the Stripe customer id from the browser. Username login uses
-- public.login_email_for_username() from part 1 instead.
revoke select on public.profiles from anon, authenticated;
grant select (id, username, display_name, bio, avatar_color, avatar_url, created_at,
              home_airport, fav_plane, fav_airline, strikes, strike_dates, account_status,
              last_name_change, color_theme, is_public, is_admin,
              subscription_tier, subscription_expires_at, flights_this_year, flights_year_reset)
  on public.profiles to anon, authenticated;
