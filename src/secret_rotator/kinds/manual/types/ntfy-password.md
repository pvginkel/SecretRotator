---
credential: ntfy user password
shape:
  words: is 24 URL-safe characters (letters, digits, - and _), as step 1 generates it
  pattern: '[-_A-Za-z0-9]{24}'
expires: false
---
ntfy's auth config takes the user's bcrypt hash, never the password. The leaf keeps the hash beside
the password as <user>-hash, and this plan doesn't write it: you do, in step 2, with the block in
Ansible docs/runbooks/notifications.md#rotating-one-users-password. Do that section's step 1 first,
which downloads ntfy's CLI for the block.

1. Generate the new password:
   openssl rand -base64 18 | tr '+/' '-_'
2. Write its hash with the block, before you enter the password here. The block asks for the
   password off-screen and changes <user>-hash alone.
3. Enter the same password here, right after step 2. This plan's rollout restarts ntfy, which then
   takes the new password alone. Until it has, any other restart of ntfy locks the user out.
4. Once this plan has finished, press Done on the box of <user>-hash.
5. Log in again with the new password wherever the notes say the user logs in.
