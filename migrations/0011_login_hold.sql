-- The robot saw a sign-in code sent from its own number, but that admin already signed in by
-- WhatsApp in the current 10-minute window: the page shows when to send the message again.
ALTER TABLE login_codes ADD COLUMN hold_until TEXT;
