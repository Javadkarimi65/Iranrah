-- Iranrah initial database schema for Supabase (PostgreSQL)
-- Run in Supabase Dashboard > SQL Editor only after creating your own project.
-- Sensitive operations (payments, commission settlement, balance changes) must be
-- performed by trusted server-side code, never directly from the public website.

create extension if not exists pgcrypto;

create type public.app_role as enum ('passenger', 'company', 'marketer', 'admin');
create type public.company_status as enum ('pending', 'approved', 'rejected', 'suspended');
create type public.trip_status as enum ('draft', 'published', 'cancelled', 'completed');
create type public.booking_status as enum ('pending', 'confirmed', 'cancelled', 'refunded');
create type public.cargo_status as enum ('submitted', 'quoted', 'accepted', 'in_transit', 'delivered', 'cancelled');
create type public.commission_status as enum ('pending', 'approved', 'paid', 'reversed');

create table public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text not null default '',
  phone text unique,
  role public.app_role not null default 'passenger',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table public.companies (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references public.profiles(id) on delete restrict,
  name text not null,
  registration_number text,
  phone text,
  city text,
  service_types text[] not null default '{}',
  status public.company_status not null default 'pending',
  created_at timestamptz not null default now()
);

create table public.trips (
  id uuid primary key default gen_random_uuid(),
  company_id uuid not null references public.companies(id) on delete restrict,
  origin text not null,
  destination text not null,
  departure_at timestamptz not null,
  vehicle_type text not null,
  seat_capacity integer not null check (seat_capacity > 0),
  price numeric(14,2) not null check (price >= 0),
  status public.trip_status not null default 'draft',
  created_at timestamptz not null default now()
);

create table public.bookings (
  id uuid primary key default gen_random_uuid(),
  trip_id uuid not null references public.trips(id) on delete restrict,
  passenger_id uuid not null references public.profiles(id) on delete restrict,
  seat_count integer not null check (seat_count > 0),
  total_price numeric(14,2) not null check (total_price >= 0),
  status public.booking_status not null default 'pending',
  created_at timestamptz not null default now()
);

create table public.cargo_requests (
  id uuid primary key default gen_random_uuid(),
  customer_id uuid not null references public.profiles(id) on delete restrict,
  origin text not null,
  destination text not null,
  cargo_description text not null,
  cargo_weight_kg numeric(12,2) check (cargo_weight_kg is null or cargo_weight_kg > 0),
  contact_phone text,
  status public.cargo_status not null default 'submitted',
  created_at timestamptz not null default now()
);

create table public.marketer_commissions (
  id uuid primary key default gen_random_uuid(),
  marketer_id uuid not null references public.profiles(id) on delete restrict,
  company_id uuid references public.companies(id) on delete restrict,
  booking_id uuid references public.bookings(id) on delete restrict,
  commission_type text not null check (commission_type in ('fixed', 'percentage')),
  rate numeric(14,2) not null check (rate >= 0),
  amount numeric(14,2) not null check (amount >= 0),
  status public.commission_status not null default 'pending',
  created_at timestamptz not null default now(),
  check (company_id is not null or booking_id is not null)
);

create table public.wallet_transactions (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete restrict,
  amount numeric(14,2) not null check (amount <> 0),
  transaction_type text not null check (transaction_type in ('commission', 'payout', 'refund', 'adjustment')),
  reference_id uuid,
  note text,
  created_at timestamptz not null default now()
);

create index trips_route_departure_idx on public.trips(origin, destination, departure_at) where status = 'published';
create index bookings_passenger_idx on public.bookings(passenger_id, created_at desc);
create index cargo_customer_idx on public.cargo_requests(customer_id, created_at desc);
create index commissions_marketer_idx on public.marketer_commissions(marketer_id, created_at desc);
create index wallet_user_idx on public.wallet_transactions(user_id, created_at desc);

-- Create a basic profile automatically whenever a user signs up.
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles (id, full_name, phone)
  values (
    new.id,
    coalesce(new.raw_user_meta_data ->> 'full_name', ''),
    nullif(new.raw_user_meta_data ->> 'phone', '')
  );
  return new;
end;
$$;

create trigger on_auth_user_created
  after insert on auth.users
  for each row execute procedure public.handle_new_user();

-- Prevent ordinary signed-in users from changing their own role.
create or replace function public.prevent_profile_role_change()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if new.role is distinct from old.role and auth.uid() is not null then
    raise exception 'Profile role changes require trusted administration';
  end if;
  return new;
end;
$$;

create trigger protect_profile_role
  before update of role on public.profiles
  for each row execute function public.prevent_profile_role_change();

alter table public.profiles enable row level security;
alter table public.companies enable row level security;
alter table public.trips enable row level security;
alter table public.bookings enable row level security;
alter table public.cargo_requests enable row level security;
alter table public.marketer_commissions enable row level security;
alter table public.wallet_transactions enable row level security;

-- Profiles: users can view and update only their own profile.
create policy "profile_select_own" on public.profiles
for select to authenticated using (id = (select auth.uid()));
create policy "profile_update_own" on public.profiles
for update to authenticated using (id = (select auth.uid()))
with check (id = (select auth.uid()));

-- Companies: owners can create and view their own applications.
create policy "company_insert_as_owner" on public.companies
for insert to authenticated with check (
  owner_id = (select auth.uid())
  and status = 'pending'::public.company_status
);
create policy "company_select_owner" on public.companies
for select to authenticated using (owner_id = (select auth.uid()) or status = 'approved');

-- Trips: published trips are publicly searchable; company owners can manage their own.
create policy "trip_public_read" on public.trips
for select to anon, authenticated using (
  status = 'published'
  or exists (select 1 from public.companies c where c.id = company_id and c.owner_id = (select auth.uid()))
);
create policy "trip_owner_insert" on public.trips
for insert to authenticated with check (
  exists (select 1 from public.companies c where c.id = company_id and c.owner_id = (select auth.uid()) and c.status = 'approved')
);
create policy "trip_owner_update" on public.trips
for update to authenticated using (
  exists (select 1 from public.companies c where c.id = company_id and c.owner_id = (select auth.uid()))
) with check (
  exists (select 1 from public.companies c where c.id = company_id and c.owner_id = (select auth.uid()))
);

-- Bookings: passengers can create and see only their own bookings.
create policy "booking_select_own" on public.bookings
for select to authenticated using (passenger_id = (select auth.uid()));
create policy "booking_insert_own" on public.bookings
for insert to authenticated with check (
  passenger_id = (select auth.uid())
  and status = 'pending'::public.booking_status
  and exists (
    select 1 from public.trips t
    where t.id = trip_id and t.status = 'published'::public.trip_status
  )
);

-- Cargo requests: customers can create and view their own requests.
create policy "cargo_select_own" on public.cargo_requests
for select to authenticated using (customer_id = (select auth.uid()));
create policy "cargo_insert_own" on public.cargo_requests
for insert to authenticated with check (customer_id = (select auth.uid()));

-- Commission and wallet data are read-only to their owner.
-- Inserts/updates are intentionally reserved for trusted server-side administration.
create policy "commission_select_own" on public.marketer_commissions
for select to authenticated using (marketer_id = (select auth.uid()));
create policy "wallet_select_own" on public.wallet_transactions
for select to authenticated using (user_id = (select auth.uid()));
