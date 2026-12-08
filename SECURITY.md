# Security

Report a vulnerability privately to the repository owner (GitHub: **Security → Report a
vulnerability** when enabled). Do not open a public issue.

If a secret leaks (`SECRET_KEY`, an admin password, a bot token): rotate it first, then remove it
from the history. Existing admin tokens stop working once `SECRET_KEY` changes.
