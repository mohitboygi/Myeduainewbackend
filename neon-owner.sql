-- MyEdu: create (or reset) the APP OWNER login. Run this AFTER neon-setup.sql.
-- 1) Replace PUT_YOUR_PASSWORD_HERE below with your own password (8+ characters, with letters AND numbers).
-- 2) Paste into the Neon SQL Editor and Run. Then clear the editor so the password does not stay on screen.
-- Login: open  your-site/#appowner  and use Login ID  owner  (not the email) with this password.
DO $$
DECLARE pw TEXT := 'Mohitgauribenpratapkumaryadav@2410';
BEGIN
  IF pw = 'PUT_YOUR_PASSWORD_HERE' OR length(pw) < 8 OR pw !~ '[A-Za-z]' OR pw !~ '[0-9]' THEN
    RAISE EXCEPTION 'First replace PUT_YOUR_PASSWORD_HERE with your own password (8+ characters, letters and numbers)';
  END IF;
  IF EXISTS (SELECT 1 FROM users WHERE role = 'owner') THEN
    UPDATE users SET login_id = 'owner', password_hash = crypt(pw, gen_salt('bf', 12)), active = TRUE, token_version = token_version + 1 WHERE role = 'owner';
  ELSE
    INSERT INTO users (role, login_id, password_hash, name, email)
    VALUES ('owner', 'owner', crypt(pw, gen_salt('bf', 12)), 'Mohit Yadav', 'mohityadavoffical1@gmail.com');
  END IF;
END $$;
SELECT login_id, role, active FROM users WHERE role = 'owner';
