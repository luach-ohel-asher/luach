
-- ---------- מבצע נקודות: מסמך הגדרות ומסמך סימונים לכל חודש. המסך קורא בלבד ----------
alter table public.docs drop constraint if exists docs_path_check;
alter table public.docs add constraint docs_path_check check (path ~ '^(board/(draft|live|urgent)|history/[0-9]{10,16}|op/(cfg|20[0-9]{2}-[0-9]{2}))$');
drop policy if exists docs_read on public.docs;
create policy docs_read on public.docs for select to authenticated
  using (public.role_in(board) in ('owner','editor')
      or ((path in ('board/live','board/urgent') or path like 'op/%') and public.role_in(board) = 'screen'));
