-- Iranrah: administrator RLS policies
-- Apply once in Supabase SQL Editor. This does not expose service-role credentials.
create or replace function public.is_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.profiles p
    where p.id = (select auth.uid())
      and p.role = 'admin'
  );
$$;

grant execute on function public.is_admin() to authenticated;

create policy "profile_admin_select_all" on public.profiles
for select to authenticated using (public.is_admin());
create policy "profile_admin_update_all" on public.profiles
for update to authenticated using (public.is_admin())
with check (public.is_admin());

create policy "company_admin_select_all" on public.companies
for select to authenticated using (public.is_admin());
create policy "company_admin_update_all" on public.companies
for update to authenticated using (public.is_admin())
with check (public.is_admin());

create policy "trip_admin_select_all" on public.trips
for select to authenticated using (public.is_admin());
create policy "trip_admin_update_all" on public.trips
for update to authenticated using (public.is_admin())
with check (public.is_admin());

create policy "booking_admin_select_all" on public.bookings
for select to authenticated using (public.is_admin());
create policy "booking_admin_update_all" on public.bookings
for update to authenticated using (public.is_admin())
with check (public.is_admin());

create policy "cargo_admin_select_all" on public.cargo_requests
for select to authenticated using (public.is_admin());
create policy "cargo_admin_update_all" on public.cargo_requests
for update to authenticated using (public.is_admin())
with check (public.is_admin());

create policy "commission_admin_select_all" on public.marketer_commissions
for select to authenticated using (public.is_admin());

create policy "wallet_admin_select_all" on public.wallet_transactions
for select to authenticated using (public.is_admin());

-- Allow only a verified admin to change a profile role; ordinary users remain blocked.
create or replace function public.prevent_profile_role_change()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if new.role is distinct from old.role
     and auth.uid() is not null
     and not public.is_admin() then
    raise exception 'Profile role changes require trusted administration';
  end if;
  return new;
end;
$$;
