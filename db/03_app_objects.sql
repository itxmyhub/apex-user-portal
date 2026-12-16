-- =============================================================================
-- User Portal - 03: objects used by the APEX pages
-- =============================================================================

-- ----------------------------------------------------------------------------
-- Sign-up view: the "Create Account" form inserts into this view and the
-- INSTEAD OF trigger validates and creates the account via APP_AUTH.
-- ----------------------------------------------------------------------------
create or replace view app_registration_v as
select cast(null as number)          as reg_id,
       cast(null as varchar2(50))    as username,
       cast(null as varchar2(255))   as email,
       cast(null as varchar2(100))   as password,
       cast(null as varchar2(100))   as confirm_password
  from dual
 where 1 = 0;

create or replace trigger app_registration_v_ioi
instead of insert on app_registration_v
for each row
begin
  app_auth.create_user(:new.username, :new.email, :new.password, :new.confirm_password);
end;
/

-- ----------------------------------------------------------------------------
-- Admin view: the "Manage Users" grid edits this view. Password hashes are
-- never exposed; typing a value in NEW_PASSWORD resets that user's password.
-- ----------------------------------------------------------------------------
create or replace view app_users_admin_v as
select user_id,
       username,
       email,
       role,
       is_active,
       created_at,
       last_login_at,
       cast(null as varchar2(100)) as new_password
  from app_users;

create or replace trigger app_users_admin_v_iou
instead of update or delete on app_users_admin_v
for each row
begin
  if deleting then
    delete from app_users where user_id = :old.user_id;
  else
    update app_users
       set username  = trim(:new.username),
           email     = trim(:new.email),
           role      = :new.role,
           is_active = :new.is_active
     where user_id = :old.user_id;
    if :new.new_password is not null then
      app_auth.set_password(:old.user_id, :new.new_password);
    end if;
  end if;
end;
/

-- ----------------------------------------------------------------------------
-- Safety net: there must always be at least one active ADMIN.
-- ----------------------------------------------------------------------------
create or replace trigger app_users_keep_admin
after update or delete on app_users
declare
  l_count number;
begin
  select count(*) into l_count from app_users where role = 'ADMIN' and is_active = 'Y';
  if l_count = 0 then
    raise_application_error(-20010, 'At least one active admin must remain.');
  end if;
end;
/
