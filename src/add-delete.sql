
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
