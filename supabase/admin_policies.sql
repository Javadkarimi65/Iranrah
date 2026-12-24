-- Iranrah admin policies for the active project.
-- SECURITY DEFINER helper is callable only by authenticated users and returns a boolean.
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
revoke execute on function private.is_admin() from public, anon;
grant execute on function private.is_admin() to authenticated;

drop policy if exists profile_admin_select_all on public.profiles;
create policy profile_admin_select_all on public.profiles
for select to authenticated using (private.is_admin());
drop policy if exists profile_admin_update_all on public.profiles;
create policy profile_admin_update_all on public.profiles
for update to authenticated using (private.is_admin()) with check (private.is_admin());

drop policy if exists company_admin_select_all on public.companies;
create policy company_admin_select_all on public.companies
for select to authenticated using (private.is_admin());
drop policy if exists company_admin_update_all on public.companies;
create policy company_admin_update_all on public.companies
for update to authenticated using (private.is_admin()) with check (private.is_admin());

drop policy if exists trip_admin_select_all on public.trips;
create policy trip_admin_select_all on public.trips
for select to authenticated using (private.is_admin());
drop policy if exists trip_admin_update_all on public.trips;
create policy trip_admin_update_all on public.trips
for update to authenticated using (private.is_admin()) with check (private.is_admin());

drop policy if exists booking_admin_select_all on public.bookings;
create policy booking_admin_select_all on public.bookings
for select to authenticated using (private.is_admin());
drop policy if exists booking_admin_update_all on public.bookings;
create policy booking_admin_update_all on public.bookings
for update to authenticated using (private.is_admin()) with check (private.is_admin());

drop policy if exists cargo_admin_select_all on public.cargo_requests;
create policy cargo_admin_select_all on public.cargo_requests
for select to authenticated using (private.is_admin());
drop policy if exists cargo_admin_update_all on public.cargo_requests;
create policy cargo_admin_update_all on public.cargo_requests
for update to authenticated using (private.is_admin()) with check (private.is_admin());

drop policy if exists commission_admin_select_all on public.marketer_commissions;
create policy commission_admin_select_all on public.marketer_commissions
for select to authenticated using (private.is_admin());
drop policy if exists wallet_admin_select_all on public.wallet_transactions;
create policy wallet_admin_select_all on public.wallet_transactions
for select to authenticated using (private.is_admin());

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
for all to authenticated using (private.is_admin()) with check (private.is_admin());
grant select, insert, update on public.commission_settings to authenticated;

-- Trusted admins can change roles; ordinary signed-in users cannot.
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
