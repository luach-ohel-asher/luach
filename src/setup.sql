-- לוח מודעות: הקמת מסד הנתונים. מדביקים הכול ב-SQL Editor של Supabase ולוחצים Run פעם אחת.
-- אפשר להריץ שוב בבטחה: הנתונים לא נמחקים.

create table if not exists public.boards (
  id uuid primary key default gen_random_uuid(),
  name text not null check (char_length(name) between 1 and 80),
  created_at timestamptz not null default now()
);
create table if not exists public.members (
  board uuid not null references public.boards on delete cascade,
  uid uuid not null references auth.users on delete cascade,
  role text not null check (role in ('owner','editor','screen')),
  label text not null default '' check (char_length(label) <= 80),
  created_at timestamptz not null default now(),
  primary key (board, uid)
);
create index if not exists members_uid on public.members (uid);
create table if not exists public.docs (
  board uuid not null references public.boards on delete cascade,
  path text not null check (path ~ '^(board/(draft|live|urgent)|history/[0-9]{10,16})$'),
  data jsonb not null check (octet_length(data::text) < 1000000),
  updated_at timestamptz not null default now(),
  primary key (board, path)
);
create table if not exists public.codes (
  code text primary key,
  kind text not null check (kind in ('new','editor','screen')),
  board uuid references public.boards on delete cascade,
  uid uuid references auth.users on delete cascade,
  made_by uuid references auth.users on delete cascade,
  expires_at timestamptz not null
);
create table if not exists public.app_admins (
  uid uuid primary key references auth.users on delete cascade
);

-- ארגון: מנהל אחד או יותר, משתמשים, ומסכים (לוחות)
create table if not exists public.orgs (
  id uuid primary key default gen_random_uuid(),
  name text not null check (char_length(name) between 1 and 80),
  seats int not null default 10 check (seats between 1 and 500),
  created_at timestamptz not null default now()
);
create table if not exists public.org_people (
  org uuid not null references public.orgs on delete cascade,
  uid uuid not null references auth.users on delete cascade,
  role text not null check (role in ('manager','user')),
  name text not null default '' check (char_length(name) <= 80),
  created_at timestamptz not null default now(),
  primary key (org, uid)
);
create index if not exists org_people_uid on public.org_people (uid);
alter table public.boards add column if not exists org uuid references public.orgs on delete cascade;
create index if not exists boards_org on public.boards (org);
alter table public.codes add column if not exists label text not null default '';
alter table public.codes add column if not exists seats int not null default 10;
-- לוחות מגרסה קודמת: כל לוח מקבל ארגון, והבעלים נעשה המנהל שלו
do $$ declare b record; o uuid; begin
  for b in select id, name from public.boards where org is null loop
    insert into public.orgs (name) values (b.name) returning id into o;
    update public.boards set org = o where id = b.id;
    insert into public.org_people (org, uid, role) select o, uid, case role when 'owner' then 'manager' else 'user' end from public.members where board = b.id and role <> 'screen';
    delete from public.members where board = b.id and role = 'owner';
  end loop;
end $$;
alter table public.boards alter column org set not null;

alter table public.orgs enable row level security;
alter table public.org_people enable row level security;
alter table public.boards enable row level security;
alter table public.members enable row level security;
alter table public.docs enable row level security;
alter table public.codes enable row level security;
alter table public.app_admins enable row level security;

revoke all on public.boards, public.members, public.docs, public.codes, public.app_admins, public.orgs, public.org_people from anon, authenticated;
grant select on public.boards, public.members to authenticated;
grant select, insert, update, delete on public.docs to authenticated;

-- מי אני בלוח הזה. מנהל ארגון הוא בעלים של כל הלוחות בארגון שלו, ורק שלו
create or replace function public.role_in(b uuid) returns text
language sql stable security definer set search_path = '' as
$$ select coalesce(
     (select 'owner' from public.boards x join public.org_people p on p.org = x.org where x.id = b and p.uid = (select auth.uid()) and p.role = 'manager'),
     (select m.role from public.members m where m.board = b and m.uid = (select auth.uid()))) $$;

create or replace function public.manages(o uuid) returns boolean
language sql stable security definer set search_path = '' as
$$ select exists (select 1 from public.org_people where org = o and uid = (select auth.uid()) and role = 'manager') $$;

create or replace function public.to_uuid(t text) returns uuid
language plpgsql immutable set search_path = '' as
$$ begin return t::uuid; exception when others then return null; end $$;

drop policy if exists boards_read on public.boards;
create policy boards_read on public.boards for select to authenticated using (public.role_in(id) is not null);

drop policy if exists members_read on public.members;
create policy members_read on public.members for select to authenticated
  using (uid = (select auth.uid()) or public.role_in(board) in ('owner','editor'));

-- מסך רואה רק את מה שפורסם. טיוטה והיסטוריה: רק מי שעורך
drop policy if exists docs_read on public.docs;
create policy docs_read on public.docs for select to authenticated
  using (public.role_in(board) in ('owner','editor')
      or (path in ('board/live','board/urgent') and public.role_in(board) = 'screen'));
drop policy if exists docs_ins on public.docs;
create policy docs_ins on public.docs for insert to authenticated with check (public.role_in(board) in ('owner','editor'));
drop policy if exists docs_upd on public.docs;
create policy docs_upd on public.docs for update to authenticated
  using (public.role_in(board) in ('owner','editor')) with check (public.role_in(board) in ('owner','editor'));
drop policy if exists docs_del on public.docs;
create policy docs_del on public.docs for delete to authenticated using (public.role_in(board) in ('owner','editor'));

-- ---------- פעולות ----------
create or replace function public.need_user(full_account boolean) returns uuid
language plpgsql stable set search_path = '' as $$
declare u uuid := auth.uid();
begin
  if u is null then raise exception 'not_signed_in'; end if;
  if full_account and coalesce((auth.jwt()->>'is_anonymous')::boolean, false) then raise exception 'need_account'; end if;
  return u;
end $$;

create or replace function public.new_code(n int, digits boolean) returns text
language plpgsql volatile set search_path = '' as $$
declare a text := case when digits then '0123456789' else 'ABCDEFGHJKMNPQRSTUVWXYZ23456789' end; r text := ''; b bytea; k int := length(a); v int;
begin
  while length(r) < n loop
    b := decode(replace(gen_random_uuid()::text, '-', ''), 'hex');
    foreach v in array array[0,1,2,3,4,5,10,11,12,13,14,15] loop
      if get_byte(b, v) < 256 - (256 % k) and length(r) < n then r := r || substr(a, get_byte(b, v) % k + 1, 1); end if;
    end loop;
  end loop;
  return r;
end $$;

drop function if exists public.create_board(text, text);
drop function if exists public.make_code(text, uuid);
-- פתיחת ארגון עם המסך הראשון שלו. החשבון הראשון במערכת הוא מנהל המערכת; כל ארגון נוסף צריך קוד ממנו
create or replace function public.open_org(p_name text, p_board text, p_code text default '') returns uuid
language plpgsql security definer set search_path = '' as $$
declare u uuid := public.need_user(true); o uuid; b uuid; n int := 500;
begin
  perform pg_advisory_xact_lock(724001);
  if not exists (select 1 from public.app_admins) then
    insert into public.app_admins values (u);
  elsif not exists (select 1 from public.app_admins where uid = u) then
    delete from public.codes where code = upper(trim(p_code)) and kind = 'new' and expires_at > now() returning seats into n;
    if n is null then raise exception 'bad_code'; end if;
  end if;
  insert into public.orgs (name, seats) values (trim(p_name), n) returning id into o;
  insert into public.org_people (org, uid, role) values (o, u, 'manager');
  insert into public.boards (name, org) values (trim(p_board), o) returning id into b;
  return b;
end $$;

create or replace function public.add_board(p_org uuid, p_name text) returns uuid
language plpgsql security definer set search_path = '' as $$
declare b uuid;
begin
  if not public.manages(p_org) then raise exception 'not_allowed'; end if;
  if (select count(*) from public.boards where org = p_org) >= 200 then raise exception 'too_many'; end if;
  insert into public.boards (name, org) values (trim(p_name), p_org) returning id into b;
  return b;
end $$;

create or replace function public.delete_board(p_board uuid) returns void
language plpgsql security definer set search_path = '' as $$
declare o uuid;
begin
  select org into o from public.boards where id = p_board;
  if o is null or not public.manages(o) then raise exception 'not_allowed'; end if;
  perform 1 from public.orgs where id = o for update;
  if (select count(*) from public.boards where org = o) < 2 then raise exception 'last_board'; end if;
  delete from public.boards where id = p_board;
end $$;

create or replace function public.am_admin() returns boolean
language sql stable security definer set search_path = '' as
$$ select exists (select 1 from public.app_admins where uid = (select auth.uid())) $$;

-- האם המערכת עוד ריקה (כדי לא לבקש קוד מהחשבון הראשון)
create or replace function public.is_first() returns boolean
language sql stable security definer set search_path = '' as
$$ select not exists (select 1 from public.app_admins) $$;

-- קוד הזמנה: 'new' לארגון חדש (רק מנהל המערכת), 'editor' למשתמש חדש במסך מסוים (רק מנהל הארגון)
create or replace function public.make_code(p_kind text, p_board uuid default null, p_name text default '', p_seats int default 10) returns text
language plpgsql security definer set search_path = '' as $$
declare u uuid := public.need_user(true); c text; o uuid;
begin
  delete from public.codes where expires_at < now();
  if p_kind = 'new' then
    if not public.am_admin() then raise exception 'not_allowed'; end if;
  elsif p_kind = 'editor' then
    select org into o from public.boards where id = p_board;
    if o is null or not public.manages(o) then raise exception 'not_allowed'; end if;
    perform 1 from public.orgs where id = o for update;
    if public.seats_used(o) >= (select seats from public.orgs where id = o) then raise exception 'no_seats'; end if;
  else raise exception 'bad_kind'; end if;
  c := public.new_code(10, false);
  insert into public.codes (code, kind, board, made_by, expires_at, label, seats)
    values (c, p_kind, case when p_kind = 'editor' then p_board end, u, now() + interval '7 days', left(trim(coalesce(p_name, '')), 80), greatest(1, least(500, coalesce(p_seats, 10))));
  return c;
end $$;

-- משתמשים שכבר הצטרפו ועוד הזמנות פתוחות
create or replace function public.seats_used(o uuid) returns int
language sql stable security definer set search_path = '' as
$$ select (select count(*) from public.org_people where org = o and role = 'user')::int
        + (select count(*) from public.codes c join public.boards b on b.id = c.board where b.org = o and c.kind = 'editor' and c.expires_at > now())::int $$;

create or replace function public.join_board(p_code text) returns uuid
language plpgsql security definer set search_path = '' as $$
declare u uuid := public.need_user(true); b uuid; o uuid; l text;
begin
  delete from public.codes where code = upper(trim(p_code)) and kind = 'editor' and expires_at > now() returning board, label into b, l;
  if b is null then raise exception 'bad_code'; end if;
  select org into o from public.boards where id = b;
  insert into public.org_people (org, uid, role, name) values (o, u, 'user', l) on conflict do nothing;
  if not public.manages(o) then insert into public.members (board, uid, role) values (b, u, 'editor') on conflict do nothing; end if;
  return b;
end $$;

create or replace function public.drop_code(p_code text) returns void
language plpgsql security definer set search_path = '' as $$
begin
  delete from public.codes c using public.boards b where c.code = p_code and c.kind = 'editor' and b.id = c.board and public.manages(b.org);
end $$;

-- מה פתוח בפניי: הארגונים שלי והמסכים שמותר לי לפתוח
create or replace function public.my_home() returns jsonb
language sql stable security definer set search_path = '' as $$
  select jsonb_build_object(
    'orgs', coalesce((select jsonb_agg(jsonb_build_object('id', o.id, 'name', o.name, 'role', p.role) order by o.created_at) from public.org_people p join public.orgs o on o.id = p.org where p.uid = auth.uid()), '[]'),
    'boards', coalesce((select jsonb_agg(jsonb_build_object('id', b.id, 'name', b.name, 'org', b.org, 'role', public.role_in(b.id)) order by b.created_at) from public.boards b
      where exists (select 1 from public.members m where m.board = b.id and m.uid = auth.uid()) or public.manages(b.org)), '[]')) $$;

-- לוח הבקרה של מנהל הארגון
create or replace function public.org_view(p_org uuid) returns jsonb
language plpgsql stable security definer set search_path = '' as $$
begin
  if not public.manages(p_org) then raise exception 'not_allowed'; end if;
  return (select jsonb_build_object('name', o.name, 'seats', o.seats, 'used', public.seats_used(o.id),
    'boards', (select jsonb_agg(jsonb_build_object('id', b.id, 'name', b.name,
        'screens', (select count(*) from public.members m where m.board = b.id and m.role = 'screen'),
        'published', (select d.updated_at from public.docs d where d.board = b.id and d.path = 'board/live')) order by b.created_at) from public.boards b where b.org = o.id),
    'people', (select jsonb_agg(jsonb_build_object('uid', p.uid, 'name', p.name, 'role', p.role, 'mail', coalesce(u.email, ''),
        'boards', coalesce((select jsonb_agg(m.board) from public.members m join public.boards b on b.id = m.board where b.org = o.id and m.uid = p.uid and m.role = 'editor'), '[]')) order by p.role, p.created_at)
        from public.org_people p join auth.users u on u.id = p.uid where p.org = o.id),
    'codes', coalesce((select jsonb_agg(jsonb_build_object('code', c.code, 'name', c.label, 'board', c.board, 'until', c.expires_at) order by c.expires_at) from public.codes c join public.boards b on b.id = c.board where b.org = o.id and c.kind = 'editor' and c.expires_at > now()), '[]'))
    from public.orgs o where o.id = p_org);
end $$;

-- איזה מסך כל משתמש עורך
create or replace function public.set_access(p_board uuid, p_uid uuid, p_on boolean) returns void
language plpgsql security definer set search_path = '' as $$
declare o uuid;
begin
  select org into o from public.boards where id = p_board;
  if o is null or not public.manages(o) or not exists (select 1 from public.org_people where org = o and uid = p_uid and role = 'user') then raise exception 'not_allowed'; end if;
  if p_on then insert into public.members (board, uid, role) values (p_board, p_uid, 'editor') on conflict do nothing;
  else delete from public.members where board = p_board and uid = p_uid and role = 'editor'; end if;
end $$;

create or replace function public.set_manager(p_org uuid, p_uid uuid, p_on boolean) returns void
language plpgsql security definer set search_path = '' as $$
begin
  perform 1 from public.orgs where id = p_org for update;
  if not public.manages(p_org) then raise exception 'not_allowed'; end if;
  if not p_on and (select count(*) from public.org_people where org = p_org and role = 'manager' and uid <> p_uid) = 0 then raise exception 'last_manager'; end if;
  update public.org_people set role = case when p_on then 'manager' else 'user' end where org = p_org and uid = p_uid;
end $$;

create or replace function public.name_person(p_org uuid, p_uid uuid, p_name text) returns void
language plpgsql security definer set search_path = '' as $$
begin
  if not public.manages(p_org) then raise exception 'not_allowed'; end if;
  update public.org_people set name = left(trim(p_name), 80) where org = p_org and uid = p_uid;
end $$;

create or replace function public.remove_person(p_org uuid, p_uid uuid) returns void
language plpgsql security definer set search_path = '' as $$
begin
  perform 1 from public.orgs where id = p_org for update;
  if not (public.manages(p_org) or p_uid = auth.uid()) then raise exception 'not_allowed'; end if;
  if (select role from public.org_people where org = p_org and uid = p_uid) = 'manager'
     and (select count(*) from public.org_people where org = p_org and role = 'manager') < 2 then raise exception 'last_manager'; end if;
  delete from public.members m using public.boards b where b.id = m.board and b.org = p_org and m.uid = p_uid and m.role <> 'screen';
  delete from public.org_people where org = p_org and uid = p_uid;
end $$;

create or replace function public.rename_org(p_org uuid, p_name text) returns void
language plpgsql security definer set search_path = '' as $$
begin
  if not public.manages(p_org) then raise exception 'not_allowed'; end if;
  update public.orgs set name = trim(p_name) where id = p_org;
end $$;

-- מנהל המערכת רואה שמות וכמויות בלבד, בלי התוכן של ארגונים אחרים
create or replace function public.admin_orgs() returns jsonb
language plpgsql stable security definer set search_path = '' as $$
begin
  if not public.am_admin() then raise exception 'not_allowed'; end if;
  return (select coalesce(jsonb_agg(jsonb_build_object('id', o.id, 'name', o.name, 'seats', o.seats, 'used', public.seats_used(o.id), 'boards', (select count(*) from public.boards b where b.org = o.id)) order by o.created_at), '[]') from public.orgs o);
end $$;
create or replace function public.set_seats(p_org uuid, p_seats int) returns void
language plpgsql security definer set search_path = '' as $$
begin
  if not public.am_admin() then raise exception 'not_allowed'; end if;
  update public.orgs set seats = greatest(1, least(500, p_seats)) where id = p_org;
end $$;

-- המסך מבקש קוד בן 6 ספרות, והעורך מקליד אותו אצלו
create or replace function public.screen_begin() returns text
language plpgsql security definer set search_path = '' as $$
declare u uuid := public.need_user(false); c text;
begin
  delete from public.codes where expires_at < now() or (kind = 'screen' and uid = u);
  for n in 1..20 loop
    c := public.new_code(6, true);
    begin
      insert into public.codes (code, kind, uid, expires_at) values (c, 'screen', u, now() + interval '15 minutes');
      return c;
    exception when unique_violation then null; end;
  end loop;
  raise exception 'try_again';
end $$;

create or replace function public.screen_claim(p_board uuid, p_code text, p_label text) returns void
language plpgsql security definer set search_path = '' as $$
declare s uuid;
begin
  perform public.need_user(true);
  if public.role_in(p_board) is null or public.role_in(p_board) not in ('owner','editor') then raise exception 'not_allowed'; end if;
  delete from public.codes where code = trim(p_code) and kind = 'screen' and expires_at > now() returning uid into s;
  if s is null then raise exception 'bad_code'; end if;
  if exists (select 1 from public.members where uid = s and role <> 'screen') then raise exception 'bad_code'; end if;
  delete from public.members where uid = s;
  insert into public.members (board, uid, role, label) values (p_board, s, 'screen', left(coalesce(nullif(trim(p_label), ''), 'מסך'), 80));
end $$;

create or replace function public.remove_member(p_board uuid, p_uid uuid) returns void
language plpgsql security definer set search_path = '' as $$
declare u uuid := public.need_user(false); r text; mine text := public.role_in(p_board);
begin
  select role into r from public.members where board = p_board and uid = p_uid;
  if r is null then return; end if;
  if r <> 'screen' then raise exception 'not_allowed'; end if;
  if mine is null or not (mine in ('owner','editor') or p_uid = u) then raise exception 'not_allowed'; end if;
  delete from public.members where board = p_board and uid = p_uid;
end $$;

create or replace function public.rename_board(p_board uuid, p_name text) returns void
language plpgsql security definer set search_path = '' as $$
begin
  if public.role_in(p_board) is distinct from 'owner' then raise exception 'not_allowed'; end if;
  update public.boards set name = trim(p_name) where id = p_board;
end $$;

revoke execute on all functions in schema public from public, anon;
grant execute on function public.role_in(uuid), public.to_uuid(text), public.need_user(boolean), public.manages(uuid), public.open_org(text,text,text), public.add_board(uuid,text), public.delete_board(uuid), public.am_admin(),
  public.my_home(), public.org_view(uuid), public.set_access(uuid,uuid,boolean), public.set_manager(uuid,uuid,boolean), public.name_person(uuid,uuid,text), public.remove_person(uuid,uuid),
  public.rename_org(uuid,text), public.drop_code(text), public.admin_orgs(), public.set_seats(uuid,int),
  public.is_first(), public.make_code(text,uuid,text,int), public.join_board(text), public.screen_begin(),
  public.screen_claim(uuid,text,text), public.remove_member(uuid,uuid), public.rename_board(uuid,text) to authenticated;
revoke execute on function public.new_code(int,boolean), public.seats_used(uuid) from authenticated;

-- ---------- קבצים: תמונות, סרטונים, גופנים ----------
insert into storage.buckets (id, name, public, file_size_limit) values ('media', 'media', false, 52428800)
  on conflict (id) do update set public = false, file_size_limit = 52428800;
drop policy if exists media_read on storage.objects;
create policy media_read on storage.objects for select to authenticated
  using (bucket_id = 'media' and public.role_in(public.to_uuid(split_part(name, '/', 1))) is not null);
drop policy if exists media_ins on storage.objects;
create policy media_ins on storage.objects for insert to authenticated
  with check (bucket_id = 'media' and public.role_in(public.to_uuid(split_part(name, '/', 1))) in ('owner','editor'));
drop policy if exists media_del on storage.objects;
create policy media_del on storage.objects for delete to authenticated
  using (bucket_id = 'media' and public.role_in(public.to_uuid(split_part(name, '/', 1))) in ('owner','editor'));

-- ---------- חיבור חי: נוכחות לכולם, דיבור ועדכונים רק ממי שעורך ----------
drop policy if exists board_hear on realtime.messages;
create policy board_hear on realtime.messages for select to authenticated
  using (split_part((select realtime.topic()), ':', 1) = 'board'
     and public.role_in(public.to_uuid(split_part((select realtime.topic()), ':', 2))) is not null);
drop policy if exists board_here on realtime.messages;
create policy board_here on realtime.messages for insert to authenticated
  with check (split_part((select realtime.topic()), ':', 1) = 'board'
     and ((extension = 'presence' and public.role_in(public.to_uuid(split_part((select realtime.topic()), ':', 2))) is not null)
       or (extension = 'broadcast' and public.role_in(public.to_uuid(split_part((select realtime.topic()), ':', 2))) in ('owner','editor'))));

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

revoke execute on function public.add_board(uuid,text), public.join_board(text), public.save_client(uuid,text,text,text,text,text,text,int,int), public.client_code(uuid), public.admin_orgs(), public.client_card(uuid), public.admin_support(), public.screen_here() from public, anon;
grant execute on function public.add_board(uuid,text), public.join_board(text), public.save_client(uuid,text,text,text,text,text,text,int,int), public.client_code(uuid), public.admin_orgs(), public.client_card(uuid), public.admin_support(), public.screen_here() to authenticated;

-- ---------- מחיקת לקוח לתמיד, גם אחרי שנכנס. רק מנהל המערכת, לא את הארגון שלו, ורק עם הקלדת השם ----------
drop function if exists public.drop_client(uuid);
create or replace function public.drop_client(p_org uuid, p_name text) returns void
language plpgsql security definer set search_path = '' as $$
begin
  if not public.am_admin() or public.manages(p_org) then raise exception 'not_allowed'; end if;
  delete from public.orgs where id = p_org and trim(name) = trim(p_name);
  if not found then raise exception 'wrong_name'; end if;
end $$;
-- קבצים שנשארו אחרי לוח שנמחק: מנהל המערכת רשאי לפנות אותם
create or replace function public.leftover(p_file text) returns boolean
language sql stable security definer set search_path = '' as
$$ select public.am_admin() and public.to_uuid(split_part(p_file, '/', 1)) is not null and not exists (select 1 from public.boards where id = public.to_uuid(split_part(p_file, '/', 1))) $$;
drop policy if exists media_left_see on storage.objects;
create policy media_left_see on storage.objects for select to authenticated using (bucket_id = 'media' and public.leftover(name));
drop policy if exists media_left_del on storage.objects;
create policy media_left_del on storage.objects for delete to authenticated using (bucket_id = 'media' and public.leftover(name));
revoke execute on function public.drop_client(uuid,text), public.leftover(text) from public, anon;
grant execute on function public.drop_client(uuid,text), public.leftover(text) to authenticated;

-- דף המסכים של הלקוח: ריבוע לכל מסך שנרכש
create or replace function public.my_home() returns jsonb
language sql stable security definer set search_path = '' as $$
  select jsonb_build_object(
    'orgs', coalesce((select jsonb_agg(jsonb_build_object('id', o.id, 'name', o.name, 'role', p.role, 'max', case when p.role = 'manager' then (select i.screens from public.org_info i where i.org = o.id) end) order by o.created_at) from public.org_people p join public.orgs o on o.id = p.org where p.uid = auth.uid()), '[]'),
    'boards', coalesce((select jsonb_agg(jsonb_build_object('id', b.id, 'name', b.name, 'org', b.org, 'role', public.role_in(b.id),
        'published', (select d.updated_at from public.docs d where d.board = b.id and d.path = 'board/live'),
        'on', exists (select 1 from public.members m where m.board = b.id and m.role = 'screen' and m.seen > now() - interval '150 seconds'),
        'guest', case when not public.may_answer(b.id) and public.role_in(b.id) = 'editor' then (select o.name from public.orgs o where o.id = b.org) end) order by b.created_at) from public.boards b
      where exists (select 1 from public.members m where m.board = b.id and m.uid = auth.uid()) or public.manages(b.org)
         or exists (select 1 from public.access_asks a where a.board = b.id and a.uid = auth.uid() and a.until > now() and public.am_admin())), '[]')) $$;

create or replace function public.save_client(p_org uuid, p_name text, p_contact text, p_phone text, p_mail text, p_address text, p_note text, p_seats int, p_screens int) returns uuid
language plpgsql security definer set search_path = '' as $$
declare o uuid := p_org;
begin
  if not public.am_admin() then raise exception 'not_allowed'; end if;
  if o is null then
    insert into public.orgs (name, seats) values (trim(p_name), p_seats) returning id into o;
    insert into public.boards (name, org) values ('מסך 1', o);
  else
    update public.orgs set name = trim(p_name), seats = p_seats where id = o;
  end if;
  insert into public.org_info (org, contact, phone, mail, address, note, screens) values (o, trim(p_contact), trim(p_phone), trim(p_mail), trim(p_address), trim(p_note), p_screens)
    on conflict (org) do update set contact = excluded.contact, phone = excluded.phone, mail = excluded.mail, address = excluded.address, note = excluded.note, screens = excluded.screens;
  return o;
end $$;

-- ---------- מבצע נקודות: מסמך הגדרות ומסמך סימונים לכל חודש. המסך קורא בלבד ----------
alter table public.docs drop constraint if exists docs_path_check;
alter table public.docs add constraint docs_path_check check (path ~ '^(board/(draft|live|urgent)|history/[0-9]{10,16}|op/(cfg|20[0-9]{2}-[0-9]{2}))$');
drop policy if exists docs_read on public.docs;
create policy docs_read on public.docs for select to authenticated
  using (public.role_in(board) in ('owner','editor')
      or ((path in ('board/live','board/urgent') or path like 'op/%') and public.role_in(board) = 'screen'));
