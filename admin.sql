-- ============================================================
-- 癖好树洞 · 管理后台（可重复执行）
-- 先跑过 supabase.sql，再在 SQL Editor 里整段执行这份。
--
-- 内容：
--   - 帖子 / 评论可以「隐藏」（前台看不到，后台能恢复）
--   - 举报表 + report() RPC；同一条被举报 5 次自动隐藏
--   - admins 表：只有在表里的 Supabase Auth 账号能调 admin_* RPC
--
-- 加管理员（先在 Authentication → Users 里建好账号）：
--   insert into public.admins (user_id)
--   select id from auth.users where email = '你的邮箱'
--   on conflict do nothing;
-- ============================================================

-- ---------- 隐藏 ----------
alter table public.secrets  add column if not exists hidden boolean not null default false;
alter table public.comments add column if not exists hidden boolean not null default false;
grant select (hidden) on public.secrets, public.comments to anon, authenticated;

drop policy if exists secrets_read  on public.secrets;
drop policy if exists comments_read on public.comments;
create policy secrets_read  on public.secrets  for select using (not hidden);
create policy comments_read on public.comments for select using (
  not hidden and exists (select 1 from public.secrets s where s.id = secret_id)
);

-- ---------- 举报 ----------
create table if not exists public.reports (
  id          bigint generated always as identity primary key,
  secret_id   uuid references public.secrets(id)  on delete cascade,
  comment_id  uuid references public.comments(id) on delete cascade,
  reason      text check (char_length(reason) <= 60),
  created_at  timestamptz not null default now(),
  check (secret_id is not null or comment_id is not null)
);
create index if not exists reports_secret_idx  on public.reports (secret_id);
create index if not exists reports_comment_idx on public.reports (comment_id);
alter table public.reports enable row level security;
revoke all on public.reports from anon, authenticated;

create or replace function public.report(p_secret uuid, p_comment uuid, p_reason text default null)
returns void language plpgsql security definer set search_path = public as $$
begin
  if p_comment is not null then
    insert into reports (comment_id, reason) values (p_comment, left(p_reason, 60));
    update comments set hidden = true
     where id = p_comment and (select count(*) from reports where comment_id = p_comment) >= 5;
  elsif p_secret is not null then
    insert into reports (secret_id, reason) values (p_secret, left(p_reason, 60));
    update secrets set hidden = true
     where id = p_secret and (select count(*) from reports where secret_id = p_secret) >= 5;
  end if;
end $$;
grant execute on function public.report(uuid, uuid, text) to anon, authenticated;

-- ---------- 管理员 ----------
create table if not exists public.admins (
  user_id     uuid primary key references auth.users(id) on delete cascade,
  created_at  timestamptz not null default now()
);
alter table public.admins enable row level security;
revoke all on public.admins from anon, authenticated;

create or replace function public.is_admin()
returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from admins where user_id = auth.uid());
$$;

-- ---------- 后台 RPC（全部先校验 is_admin） ----------
create or replace function public.admin_stats()
returns json language plpgsql stable security definer set search_path = public as $$
begin
  if not is_admin() then raise exception 'forbidden' using errcode = '42501'; end if;
  return json_build_object(
    'posts',          (select count(*) from secrets),
    'posts_today',    (select count(*) from secrets  where created_at > now() - interval '24 hours'),
    'comments',       (select count(*) from comments),
    'comments_today', (select count(*) from comments where created_at > now() - interval '24 hours'),
    'hidden',         (select count(*) from secrets where hidden) + (select count(*) from comments where hidden),
    'reported',       (select count(distinct coalesce(secret_id, comment_id)) from reports),
    'seed',           (select count(*) from secrets where uid = 'seed')
  );
end $$;

create or replace function public.admin_list(
  p_q text default null, p_tag text default null, p_filter text default 'all',
  p_limit int default 30, p_offset int default 0)
returns table (id uuid, body text, tag text, name text, likes int, created_at timestamptz,
               hidden boolean, is_seed boolean, cm_count int, report_count int)
language plpgsql stable security definer set search_path = public as $$
#variable_conflict use_column
begin
  if not is_admin() then raise exception 'forbidden' using errcode = '42501'; end if;
  return query
  with base as (
    select s.*,
      (select count(*)::int from comments c where c.secret_id = s.id) as n_cm,
      (select count(*)::int from reports r
        where r.secret_id = s.id
           or r.comment_id in (select c.id from comments c where c.secret_id = s.id)) as n_rep
    from secrets s
    where (coalesce(p_q, '') = '' or s.body ilike '%' || p_q || '%' or s.name ilike '%' || p_q || '%')
      and (coalesce(p_tag, '') = '' or s.tag = p_tag)
  )
  select b.id, b.body, b.tag, b.name, b.likes, b.created_at, b.hidden,
         coalesce(b.uid = 'seed', false), b.n_cm, b.n_rep
  from base b
  where p_filter = 'all'
     or (p_filter = 'reported' and b.n_rep > 0)
     or (p_filter = 'hidden'   and b.hidden)
     or (p_filter = 'seed'     and b.uid = 'seed')
     or (p_filter = 'real'     and coalesce(b.uid, '') <> 'seed')
  order by case when p_filter = 'reported' then b.n_rep else 0 end desc, b.created_at desc
  limit least(greatest(p_limit, 1), 200) offset greatest(p_offset, 0);
end $$;

create or replace function public.admin_comments(p_secret uuid)
returns table (id uuid, body text, name text, likes int, created_at timestamptz,
               hidden boolean, is_seed boolean, report_count int)
language plpgsql stable security definer set search_path = public as $$
#variable_conflict use_column
begin
  if not is_admin() then raise exception 'forbidden' using errcode = '42501'; end if;
  return query
  select c.id, c.body, c.name, c.likes, c.created_at, c.hidden, coalesce(c.uid = 'seed', false),
         (select count(*)::int from reports r where r.comment_id = c.id)
  from comments c where c.secret_id = p_secret
  order by c.created_at;
end $$;

-- p_kind: 'post' | 'comment'
create or replace function public.admin_set_hidden(p_kind text, p_id uuid, p_hidden boolean)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not is_admin() then raise exception 'forbidden' using errcode = '42501'; end if;
  if p_kind = 'comment' then update comments set hidden = p_hidden where id = p_id;
  else update secrets set hidden = p_hidden where id = p_id; end if;
end $$;

create or replace function public.admin_delete(p_kind text, p_id uuid)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not is_admin() then raise exception 'forbidden' using errcode = '42501'; end if;
  if p_kind = 'comment' then delete from comments where id = p_id;
  else delete from secrets where id = p_id; end if;
end $$;

-- 处理完一条帖子：清掉它和它评论上的举报
create or replace function public.admin_clear_reports(p_secret uuid)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not is_admin() then raise exception 'forbidden' using errcode = '42501'; end if;
  delete from reports
   where secret_id = p_secret
      or comment_id in (select id from comments where secret_id = p_secret);
end $$;

create or replace function public.admin_purge_seed()
returns int language plpgsql security definer set search_path = public as $$
declare n int;
begin
  if not is_admin() then raise exception 'forbidden' using errcode = '42501'; end if;
  delete from secrets where uid = 'seed';
  get diagnostics n = row_count;
  return n;
end $$;

-- 权限：is_admin / admin_* 只给登录用户，匿名调不了
revoke execute on function public.is_admin()                                from public, anon;
revoke execute on function public.admin_stats()                             from public, anon;
revoke execute on function public.admin_list(text, text, text, int, int)    from public, anon;
revoke execute on function public.admin_comments(uuid)                      from public, anon;
revoke execute on function public.admin_set_hidden(text, uuid, boolean)     from public, anon;
revoke execute on function public.admin_delete(text, uuid)                  from public, anon;
revoke execute on function public.admin_clear_reports(uuid)                 from public, anon;
revoke execute on function public.admin_purge_seed()                        from public, anon;
grant  execute on function public.is_admin()                                to authenticated;
grant  execute on function public.admin_stats()                             to authenticated;
grant  execute on function public.admin_list(text, text, text, int, int)    to authenticated;
grant  execute on function public.admin_comments(uuid)                      to authenticated;
grant  execute on function public.admin_set_hidden(text, uuid, boolean)     to authenticated;
grant  execute on function public.admin_delete(text, uuid)                  to authenticated;
grant  execute on function public.admin_clear_reports(uuid)                 to authenticated;
grant  execute on function public.admin_purge_seed()                        to authenticated;

notify pgrst, 'reload schema';
