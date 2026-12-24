-- Iranrah admin policies for the active Supabase project.
-- Apply once in Supabase SQL Editor. Never place a service-role key in the browser.

create schema if not exists private;

create or replace function private.is_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.profiles p
    where p.id = (select auth.uid())
      and p.role = 'admin'::public.app_role
  );
$$;
revoke all on function private.is_admin() from public, anon;
grant usage on schema private to authenticated;
grant execute on function private.is_admin() to authenticated;

-- Profiles: each user sees/updates their own profile; admins can manage all.
drop policy if exists profile_admin_select_all on public.profiles;
drop policy if exists profile_admin_update_all on public.profiles;
drop policy if exists profile_select_own on public.profiles;
drop policy if exists profile_update_own on public.profiles;
create policy profile_select_own on public.profiles
for select to authenticated
using (id = (select auth.uid()) or private.is_admin());
create policy profile_update_own on public.profiles
for update to authenticated
using (id = (select auth.uid()) or private.is_admin())
with check (id = (select auth.uid()) or private.is_admin());

-- New company applications must remain pending until an administrator reviews them.
drop policy if exists company_insert_as_owner on public.companies;
create policy company_insert_as_owner on public.companies
for insert to authenticated
with check (owner_id = (select auth.uid()) and status = 'pending'::public.company_status);

-- New bookings must start pending and can only target a published trip.
drop policy if exists booking_insert_own on public.bookings;
create policy booking_insert_own on public.bookings
for insert to authenticated
with check (
  passenger_id = (select auth.uid())
  and status = 'pending'::public.booking_status
  and exists (select 1 from public.trips t
              where t.id = bookings.trip_id
                and t.status = 'published'::public.trip_status)
);

-- Companies.
drop policy if exists company_admin_select_all on public.companies;
drop policy if exists company_admin_update_all on public.companies;
drop policy if exists company_select_owner on public.companies;
create policy company_select_owner on public.companies
for select to authenticated
using (owner_id = (select auth.uid()) or status = 'approved'::public.company_status or private.is_admin());
create policy company_admin_update_all on public.companies
for update to authenticated using (private.is_admin())
with check (private.is_admin());

-- Trips: public visitors see published trips only.
drop policy if exists trip_admin_select_all on public.trips;
drop policy if exists trip_admin_update_all on public.trips;
drop policy if exists trip_public_read on public.trips;
drop policy if exists trip_public_read_anon on public.trips;
drop policy if exists trip_public_read_authenticated on public.trips;
create policy trip_public_read_anon on public.trips
for select to anon using (status = 'published'::public.trip_status);
create policy trip_public_read_authenticated on public.trips
for select to authenticated
using (
  status = 'published'::public.trip_status
  or exists (select 1 from public.companies c
             where c.id = trips.company_id and c.owner_id = (select auth.uid()))
  or private.is_admin()
);
drop policy if exists trip_owner_update on public.trips;
create policy trip_owner_update on public.trips
for update to authenticated
using (
  exists (select 1 from public.companies c
          where c.id = trips.company_id and c.owner_id = (select auth.uid()))
  or private.is_admin()
)
with check (
  exists (select 1 from public.companies c
          where c.id = trips.company_id and c.owner_id = (select auth.uid()))
  or private.is_admin()
);

-- Bookings.
drop policy if exists booking_admin_select_all on public.bookings;
drop policy if exists booking_admin_update_all on public.bookings;
drop policy if exists booking_select_own on public.bookings;
create policy booking_select_own on public.bookings
for select to authenticated
using (passenger_id = (select auth.uid()) or private.is_admin());
create policy booking_admin_update_all on public.bookings
for update to authenticated using (private.is_admin())
with check (private.is_admin());

-- Cargo requests.
drop policy if exists cargo_admin_select_all on public.cargo_requests;
drop policy if exists cargo_admin_update_all on public.cargo_requests;
drop policy if exists cargo_select_own on public.cargo_requests;
create policy cargo_select_own on public.cargo_requests
for select to authenticated
using (customer_id = (select auth.uid()) or private.is_admin());
create policy cargo_admin_update_all on public.cargo_requests
for update to authenticated using (private.is_admin())
with check (private.is_admin());

-- Marketer commissions and wallet transactions are read-only to their owner.
drop policy if exists commission_admin_select_all on public.marketer_commissions;
drop policy if exists commission_select_own on public.marketer_commissions;
create policy commission_select_own on public.marketer_commissions
for select to authenticated
using (marketer_id = (select auth.uid()) or private.is_admin());
drop policy if exists wallet_admin_select_all on public.wallet_transactions;
drop policy if exists wallet_select_own on public.wallet_transactions;
create policy wallet_select_own on public.wallet_transactions
for select to authenticated
using (user_id = (select auth.uid()) or private.is_admin());

-- Configurable marketer commission rule (fixed amount or percentage).
create table if not exists public.commission_settings (
  id boolean primary key default true check (id = true),
  commission_type text not null default 'fixed'
    check (commission_type in ('fixed', 'percentage')),
  rate numeric(14,2) not null default 0 check (rate >= 0),
  updated_by uuid references public.profiles(id),
  updated_at timestamptz not null default now()
);
alter table public.commission_settings enable row level security;
insert into public.commission_settings (id, commission_type, rate)
values (true, 'fixed', 0) on conflict (id) do nothing;
drop policy if exists commission_settings_admin_all on public.commission_settings;
create policy commission_settings_admin_all on public.commission_settings
for all to authenticated using (private.is_admin())
with check (private.is_admin());
grant select, insert, update on public.commission_settings to authenticated;
create index if not exists commission_settings_updated_by_idx
on public.commission_settings (updated_by);

-- Trusted admins can change profile roles; ordinary signed-in users cannot.
create or replace function public.prevent_profile_role_change()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if new.role is distinct from old.role
     and auth.uid() is not null
     and not private.is_admin() then
    raise exception 'Profile role changes require trusted administration';
  end if;
  return new;
end;
$$;
revoke execute on function public.prevent_profile_role_change() from public, anon, authenticated;
