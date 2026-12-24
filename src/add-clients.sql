
-- ---------- כרטיס לקוח: פרטי הארגון, כמה רכש, והקמת לקוח על ידי מנהל המערכת ----------
create table if not exists public.org_info (
  org uuid primary key references public.orgs on delete cascade,
  contact text not null default '' check (char_length(contact) <= 80),
  phone text not null default '' check (char_length(phone) <= 40),
  mail text not null default '' check (char_length(mail) <= 120),
  address text not null default '' check (char_length(address) <= 160),
  note text not null default '' check (char_length(note) <= 1000),
  screens int check (screens between 1 and 200)
);
alter table public.org_info enable row level security;
revoke all on public.org_info from anon, authenticated;
alter table public.codes drop constraint if exists codes_kind_check;
alter table public.codes add constraint codes_kind_check check (kind in ('new','editor','screen','manager'));

create or replace function public.add_board(p_org uuid, p_name text) returns uuid
language plpgsql security definer set search_path = '' as $$
declare b uuid;
begin
  if not public.manages(p_org) then raise exception 'not_allowed'; end if;
  perform 1 from public.orgs where id = p_org for update;
  if (select count(*) from public.boards where org = p_org) >= coalesce((select screens from public.org_info where org = p_org), 200) then raise exception 'no_screens'; end if;
  insert into public.boards (name, org) values (trim(p_name), p_org) returning id into b;
  return b;
end $$;

create or replace function public.join_board(p_code text) returns uuid
language plpgsql security definer set search_path = '' as $$
declare u uuid := public.need_user(true); b uuid; o uuid; l text; k text;
begin
  delete from public.codes where code = upper(trim(p_code)) and kind in ('editor','manager') and expires_at > now() returning board, label, kind into b, l, k;
  if b is null then raise exception 'bad_code'; end if;
  select org into o from public.boards where id = b;
  if k = 'manager' then
    insert into public.org_people (org, uid, role, name) values (o, u, 'manager', l) on conflict (org, uid) do update set role = 'manager';
    return b;
  end if;
  insert into public.org_people (org, uid, role, name) values (o, u, 'user', l) on conflict do nothing;
  if not public.manages(o) then insert into public.members (board, uid, role) values (b, u, 'editor') on conflict do nothing; end if;
  return b;
end $$;

create or replace function public.save_client(p_org uuid, p_name text, p_contact text, p_phone text, p_mail text, p_address text, p_note text, p_seats int, p_screens int) returns uuid
language plpgsql security definer set search_path = '' as $$
declare o uuid := p_org;
begin
  if not public.am_admin() then raise exception 'not_allowed'; end if;
  if o is null then
    insert into public.orgs (name, seats) values (trim(p_name), p_seats) returning id into o;
    insert into public.boards (name, org) values ('מסך ראשון', o);
  else
    update public.orgs set name = trim(p_name), seats = p_seats where id = o;
  end if;
  insert into public.org_info (org, contact, phone, mail, address, note, screens) values (o, trim(p_contact), trim(p_phone), trim(p_mail), trim(p_address), trim(p_note), p_screens)
    on conflict (org) do update set contact = excluded.contact, phone = excluded.phone, mail = excluded.mail, address = excluded.address, note = excluded.note, screens = excluded.screens;
  return o;
end $$;

-- קישור כניסה למנהל של הלקוח. רק כל עוד אין לארגון מנהל, כדי שמנהל המערכת לא יכניס אנשים לארגון פעיל
create or replace function public.client_code(p_org uuid) returns text
language plpgsql security definer set search_path = '' as $$
declare c text; b uuid;
begin
  if not public.am_admin() or exists (select 1 from public.org_people where org = p_org and role = 'manager') then raise exception 'not_allowed'; end if;
  select id into b from public.boards where org = p_org order by created_at limit 1;
  if b is null then raise exception 'not_allowed'; end if;
  delete from public.codes where kind = 'manager' and board in (select id from public.boards where org = p_org);
  c := public.new_code(10, false);
  insert into public.codes (code, kind, board, made_by, expires_at, label) values (c, 'manager', b, auth.uid(), now() + interval '7 days', coalesce((select contact from public.org_info where org = p_org), ''));
  return c;
end $$;

create or replace function public.drop_client(p_org uuid) returns void
language plpgsql security definer set search_path = '' as $$
begin
  if not public.am_admin() or exists (select 1 from public.org_people where org = p_org) then raise exception 'not_allowed'; end if;
  delete from public.orgs where id = p_org;
end $$;

create or replace function public.admin_orgs() returns jsonb
language plpgsql stable security definer set search_path = '' as $$
begin
  if not public.am_admin() then raise exception 'not_allowed'; end if;
  return (select coalesce(jsonb_agg(jsonb_build_object('id', o.id, 'name', o.name, 'seats', o.seats, 'used', public.seats_used(o.id), 'since', o.created_at, 'mine', public.manages(o.id),
    'on', exists (select 1 from public.org_people p where p.org = o.id and p.role = 'manager'),
    'contact', coalesce(i.contact, ''), 'phone', coalesce(i.phone, ''), 'max', i.screens,
    'boards', (select count(*) from public.boards b where b.org = o.id),
    'screens', (select count(*) from public.members m join public.boards b on b.id = m.board where b.org = o.id and m.role = 'screen'),
    'last', (select max(d.updated_at) from public.docs d join public.boards b on b.id = d.board where b.org = o.id and d.path = 'board/live')) order by o.created_at), '[]')
    from public.orgs o left join public.org_info i on i.org = o.id);
end $$;

create or replace function public.client_card(p_org uuid) returns jsonb
language plpgsql stable security definer set search_path = '' as $$
begin
  if not public.am_admin() then raise exception 'not_allowed'; end if;
  return (select jsonb_build_object('contact', coalesce(i.contact, ''), 'phone', coalesce(i.phone, ''), 'mail', coalesce(i.mail, ''), 'address', coalesce(i.address, ''), 'note', coalesce(i.note, ''), 'max', i.screens, 'mine', public.manages(o.id),
    'on', exists (select 1 from public.org_people p where p.org = o.id and p.role = 'manager'),
    'code', (select c.code from public.codes c join public.boards b on b.id = c.board where b.org = o.id and c.kind = 'manager' and c.expires_at > now() limit 1),
    'until', (select c.expires_at from public.codes c join public.boards b on b.id = c.board where b.org = o.id and c.kind = 'manager' and c.expires_at > now() limit 1))
    from public.orgs o left join public.org_info i on i.org = o.id where o.id = p_org);
end $$;

-- מסך פעיל: כל מכשיר מסך מודיע פעם בדקה שהוא דולק
alter table public.members add column if not exists seen timestamptz;
create or replace function public.screen_here() returns void
language sql security definer set search_path = '' as
$$ update public.members set seen = now() where uid = (select auth.uid()) and role = 'screen' $$;

create or replace function public.admin_support() returns jsonb
language plpgsql stable security definer set search_path = '' as $$
begin
  if not public.am_admin() then raise exception 'not_allowed'; end if;
  return coalesce((select jsonb_agg(jsonb_build_object('board', b.id, 'name', b.name, 'org', o.name, 'orgid', o.id,
      'on', (select count(*) from public.members m where m.board = b.id and m.role = 'screen' and m.seen > now() - interval '150 seconds'),
      'devices', (select count(*) from public.members m where m.board = b.id and m.role = 'screen'),
      'seen', (select max(m.seen) from public.members m where m.board = b.id and m.role = 'screen'),
      'people', exists (select 1 from public.org_people p where p.org = o.id),
      'asked', a.asked_at, 'until', a.until, 'by', coalesce(nullif((select p.name from public.org_people p where p.uid = a.ok_by and p.org = o.id), ''), u.email, ''),
      'state', case when a.until > now() then 'open' when a.board is not null and a.until is null then 'asked' else '' end) order by o.created_at, b.created_at)
    from public.boards b join public.orgs o on o.id = b.org left join public.access_asks a on a.board = b.id and a.uid = auth.uid() left join auth.users u on u.id = a.ok_by
    where not public.may_answer(b.id)), '[]');
end $$;

revoke execute on function public.add_board(uuid,text), public.join_board(text), public.save_client(uuid,text,text,text,text,text,text,int,int), public.client_code(uuid), public.drop_client(uuid), public.admin_orgs(), public.client_card(uuid), public.admin_support(), public.screen_here() from public, anon;
grant execute on function public.add_board(uuid,text), public.join_board(text), public.save_client(uuid,text,text,text,text,text,text,int,int), public.client_code(uuid), public.drop_client(uuid), public.admin_orgs(), public.client_card(uuid), public.admin_support(), public.screen_here() to authenticated;
