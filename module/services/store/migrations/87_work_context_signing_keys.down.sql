SET LOCAL lock_timeout = '15s';
-- Dropping the ring returns the host to one key: an image rolled back below
-- this migration signs with the key its key service delivers and publishes
-- that key alone. Every capability a key created by a rotation signed stops
-- verifying at once (it lives fifteen minutes at most), and the sealed
-- private halves are destroyed with the table. Rotate back onto the key
-- service's key before rolling back, or accept that refusal.
DROP TABLE public.work_context_signing_keys;
