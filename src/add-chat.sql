
-- ---------- הערות ממשתמשים למנהל המערכת, ופרטי האפליקציה שרק הוא עורך ----------
create table if not exists public.notes (
  id bigint generated always as identity primary key,
  uid uuid not null references auth.users on delete cascade,
  from_admin boolean not null default false,
  body text not null check (char_length(body) between 1 and 2000),
  seen boolean not null default false,
  at timestamptz not null default now()
);
create index if not exists notes_uid on public.notes (uid, id);
create table if not exists public.app_info (
  one boolean primary key default true check (one),
  name text not null default 'לוח מודעות' check (char_length(name) between 1 and 60),
  hello text not null default '' check (char_length(hello) <= 300),
  news text not null default '' check (char_length(news) <= 500),
  news_at timestamptz
);
insert into public.app_info default values on conflict do nothing;
alter table public.notes enable row level security;
alter table public.app_info enable row level security;
revoke all on public.notes, public.app_info from anon, authenticated;

create or replace function public.about_app() returns jsonb
language sql stable security definer set search_path = '' as
$$ select jsonb_build_object('name', name, 'hello', hello, 'news', news, 'news_at', news_at) from public.app_info $$;

create or replace function public.edit_app(p_name text, p_hello text, p_news text) returns void
language plpgsql security definer set search_path = '' as $$
begin
  if not public.am_admin() then raise exception 'not_allowed'; end if;
  update public.app_info set name = trim(p_name), hello = trim(p_hello), news = trim(p_news),
    news_at = case when trim(p_news) = '' then null when trim(p_news) is distinct from news then now() else news_at end where one;
end $$;

-- משתמש כותב רק בשיחה שלו. רק מנהל המערכת יכול לענות לאחרים
create or replace function public.send_note(p_body text, p_to uuid default null) returns void
language plpgsql security definer set search_path = '' as $$
declare u uuid := public.need_user(true);
begin
  if p_to is not null and not public.am_admin() then raise exception 'not_allowed'; end if;
  if p_to is null and (select count(*) from public.notes where uid = u and not from_admin and at > now() - interval '1 hour') >= 40 then raise exception 'slow_down'; end if;
  insert into public.notes (uid, from_admin, body) values (coalesce(p_to, u), p_to is not null, trim(p_body));
end $$;

create or replace function public.read_notes(p_who uuid default null) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare u uuid := public.need_user(true); w uuid := coalesce(p_who, u);
begin
  if p_who is not null and not public.am_admin() then raise exception 'not_allowed'; end if;
  update public.notes set seen = true where uid = w and not seen and from_admin = (p_who is null);
  return coalesce((select jsonb_agg(jsonb_build_object('id', n.id, 'admin', n.from_admin, 'body', n.body, 'at', n.at, 'seen', n.seen) order by n.id) from (select * from public.notes where uid = w order by id desc limit 200) n), '[]');
end $$;

create or replace function public.notes_inbox() returns jsonb
language plpgsql stable security definer set search_path = '' as $$
begin
  if not public.am_admin() then raise exception 'not_allowed'; end if;
  return coalesce((select jsonb_agg(x.j order by x.last desc) from (
    select max(n.id) as last, jsonb_build_object('uid', n.uid, 'mail', coalesce(u.email, ''),
      'name', coalesce((select p.name from public.org_people p where p.uid = n.uid and p.name <> '' limit 1), ''),
      'org', coalesce((select string_agg(o.name, ', ') from public.org_people p join public.orgs o on o.id = p.org where p.uid = n.uid), ''),
      'new', count(*) filter (where not n.seen and not n.from_admin), 'at', max(n.at),
      'text', (select left(m.body, 90) from public.notes m where m.uid = n.uid order by m.id desc limit 1)) as j
    from public.notes n join auth.users u on u.id = n.uid group by n.uid, u.email) x), '[]');
end $$;

-- ---------- גישה זמנית של מנהל המערכת למסך של ארגון אחר, רק אחרי שמשתמש שם אישר ----------
create table if not exists public.access_asks (
  board uuid not null references public.boards on delete cascade,
  uid uuid not null references auth.users on delete cascade,
  asked_at timestamptz not null default now(),
  ok_by uuid references auth.users on delete set null,
  until timestamptz,
  primary key (board, uid)
);
alter table public.access_asks enable row level security;
revoke all on public.access_asks from anon, authenticated;

create or replace function public.role_in(b uuid) returns text
language sql stable security definer set search_path = '' as
$$ select coalesce(
     (select 'owner' from public.boards x join public.org_people p on p.org = x.org where x.id = b and p.uid = (select auth.uid()) and p.role = 'manager'),
     (select m.role from public.members m where m.board = b and m.uid = (select auth.uid())),
     (select 'editor' from public.access_asks a join public.app_admins g on g.uid = a.uid where a.board = b and a.uid = (select auth.uid()) and a.until > now())) $$;

-- מי רשאי לאשר: מנהל הארגון, או משתמש שעורך את המסך הזה. לא מנהל המערכת עצמו דרך האישור הזמני
create or replace function public.may_answer(b uuid) returns boolean
language sql stable security definer set search_path = '' as
$$ select exists (select 1 from public.boards x join public.org_people p on p.org = x.org where x.id = b and p.uid = (select auth.uid()) and p.role = 'manager')
       or exists (select 1 from public.members m where m.board = b and m.uid = (select auth.uid()) and m.role = 'editor') $$;

create or replace function public.ask_access(p_board uuid) returns void
language plpgsql security definer set search_path = '' as $$
begin
  if not public.am_admin() then raise exception 'not_allowed'; end if;
  insert into public.access_asks (board, uid) values (p_board, auth.uid())
    on conflict (board, uid) do update set asked_at = now(), ok_by = null, until = null where public.access_asks.until is null or public.access_asks.until <= now();
end $$;

create or replace function public.answer_access(p_board uuid, p_ok boolean) returns void
language plpgsql security definer set search_path = '' as $$
begin
  if not public.may_answer(p_board) then raise exception 'not_allowed'; end if;
  if p_ok then update public.access_asks set ok_by = auth.uid(), until = now() + interval '24 hours' where board = p_board and until is null and asked_at > now() - interval '7 days';
  else delete from public.access_asks where board = p_board; end if;
end $$;

create or replace function public.leave_access(p_board uuid) returns void
language sql security definer set search_path = '' as
$$ delete from public.access_asks where board = p_board and uid = (select auth.uid()) $$;

create or replace function public.my_home() returns jsonb
language sql stable security definer set search_path = '' as $$
  select jsonb_build_object(
    'orgs', coalesce((select jsonb_agg(jsonb_build_object('id', o.id, 'name', o.name, 'role', p.role) order by o.created_at) from public.org_people p join public.orgs o on o.id = p.org where p.uid = auth.uid()), '[]'),
    'boards', coalesce((select jsonb_agg(jsonb_build_object('id', b.id, 'name', b.name, 'org', b.org, 'role', public.role_in(b.id),
        'guest', case when not public.may_answer(b.id) and public.role_in(b.id) = 'editor' then (select o.name from public.orgs o where o.id = b.org) end) order by b.created_at) from public.boards b
      where exists (select 1 from public.members m where m.board = b.id and m.uid = auth.uid()) or public.manages(b.org)
         or exists (select 1 from public.access_asks a where a.board = b.id and a.uid = auth.uid() and a.until > now() and public.am_admin())), '[]')) $$;

-- מה מנהל המערכת רואה על ארגון: משתמשים, מסכים ופעילות. בלי התוכן של הלוחות
create or replace function public.admin_org(p_org uuid) returns jsonb
language plpgsql stable security definer set search_path = '' as $$
begin
  if not public.am_admin() then raise exception 'not_allowed'; end if;
  return (select jsonb_build_object('id', o.id, 'name', o.name, 'seats', o.seats, 'used', public.seats_used(o.id), 'since', o.created_at,
    'boards', coalesce((select jsonb_agg(jsonb_build_object('id', b.id, 'name', b.name, 'mine', public.may_answer(b.id),
        'screens', (select count(*) from public.members m where m.board = b.id and m.role = 'screen'),
        'published', (select d.updated_at from public.docs d where d.board = b.id and d.path = 'board/live'),
        'access', (select case when a.until > now() then 'open' when a.until is null then 'asked' end from public.access_asks a where a.board = b.id and a.uid = auth.uid()),
        'until', (select a.until from public.access_asks a where a.board = b.id and a.uid = auth.uid())) order by b.created_at) from public.boards b where b.org = o.id), '[]'),
    'people', coalesce((select jsonb_agg(jsonb_build_object('uid', p.uid, 'name', p.name, 'mail', coalesce(u.email, ''), 'role', p.role, 'since', p.created_at, 'last', u.last_sign_in_at,
        'boards', coalesce((select string_agg(b.name, ', ') from public.members m join public.boards b on b.id = m.board where b.org = o.id and m.uid = p.uid and m.role = 'editor'), '')) order by p.role, p.created_at)
        from public.org_people p join auth.users u on u.id = p.uid where p.org = o.id), '[]'))
    from public.orgs o where o.id = p_org);
end $$;

-- תמיכה מרחוק: כל הבקשות והגישות הפתוחות שלי במקום אחד
create or replace function public.admin_support() returns jsonb
language plpgsql stable security definer set search_path = '' as $$
begin
  if not public.am_admin() then raise exception 'not_allowed'; end if;
  return coalesce((select jsonb_agg(jsonb_build_object('board', b.id, 'name', b.name, 'org', o.name, 'orgid', o.id, 'asked', a.asked_at, 'until', a.until, 'by', coalesce(nullif((select p.name from public.org_people p where p.uid = a.ok_by and p.org = o.id), ''), u.email, ''),
      'state', case when a.until > now() then 'open' when a.until is null then 'asked' else 'over' end) order by a.until > now() desc nulls last, a.asked_at desc)
    from public.access_asks a join public.boards b on b.id = a.board join public.orgs o on o.id = b.org left join auth.users u on u.id = a.ok_by where a.uid = auth.uid()), '[]');
end $$;

create or replace function public.admin_orgs() returns jsonb
language plpgsql stable security definer set search_path = '' as $$
begin
  if not public.am_admin() then raise exception 'not_allowed'; end if;
  return (select coalesce(jsonb_agg(jsonb_build_object('id', o.id, 'name', o.name, 'seats', o.seats, 'used', public.seats_used(o.id), 'since', o.created_at,
    'boards', (select count(*) from public.boards b where b.org = o.id),
    'screens', (select count(*) from public.members m join public.boards b on b.id = m.board where b.org = o.id and m.role = 'screen'),
    'last', (select max(d.updated_at) from public.docs d join public.boards b on b.id = d.board where b.org = o.id and d.path = 'board/live')) order by o.created_at), '[]') from public.orgs o);
end $$;

create or replace function public.notes_new() returns jsonb
language sql stable security definer set search_path = '' as
$$ select jsonb_build_object('admin', public.am_admin(), 'mine', (select count(*) from public.notes where uid = (select auth.uid()) and from_admin and not seen),
     'inbox', case when public.am_admin() then (select count(*) from public.notes where not from_admin and not seen) else 0 end,
     'asks', coalesce((select jsonb_agg(jsonb_build_object('board', b.id, 'name', b.name, 'until', a.until)) from public.access_asks a join public.boards b on b.id = a.board
        where a.uid <> (select auth.uid()) and public.may_answer(b.id) and (a.until > now() or (a.until is null and a.asked_at > now() - interval '7 days'))), '[]')) $$;

revoke execute on function public.about_app(), public.edit_app(text,text,text), public.send_note(text,uuid), public.read_notes(uuid), public.notes_inbox(), public.notes_new(),
  public.may_answer(uuid), public.ask_access(uuid), public.answer_access(uuid,boolean), public.leave_access(uuid), public.admin_org(uuid), public.admin_support(), public.admin_orgs(), public.my_home(), public.role_in(uuid) from public, anon;
grant execute on function public.about_app() to anon, authenticated;
grant execute on function public.edit_app(text,text,text), public.send_note(text,uuid), public.read_notes(uuid), public.notes_inbox(), public.notes_new(),
  public.may_answer(uuid), public.ask_access(uuid), public.answer_access(uuid,boolean), public.leave_access(uuid), public.admin_org(uuid), public.admin_support(), public.admin_orgs(), public.my_home(), public.role_in(uuid) to authenticated;
