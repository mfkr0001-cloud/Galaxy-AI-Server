# Galaxy Keys — Google Sign-In patch

## Apply
1. Extract this ZIP into the root of your `Galaxy-AI-Server` repository (the folder containing `package.json`).
2. Run:
   ```bash
   node apply-google-oauth.mjs
   npm run check
   ```
3. Review the five changed files and commit/push them to GitHub.
4. In Render, ensure these environment variables exist:
   - `GOOGLE_CLIENT_ID`
   - `GOOGLE_CLIENT_SECRET`
   - `GOOGLE_REDIRECT_URI=https://galaxy-ai-server.onrender.com/auth/google/callback`
5. In Google Cloud OAuth Web Client, the authorized redirect URI must exactly match:
   `https://galaxy-ai-server.onrender.com/auth/google/callback`
6. Wait for Render to deploy, then test Google sign-in.

## What it does
- Adds a Google sign-in button.
- Uses OAuth authorization-code flow with a random state cookie.
- Exchanges the code server-side and validates the returned ID token with Google's tokeninfo endpoint (issuer, audience, expiry, verified email).
- Adds a nullable password hash and unique Google subject column, preserving existing password accounts.
- On first Google sign-in, creates a Galaxy account and personal API key. The new key is delivered once through a short-lived HttpOnly cookie and shown in the existing key modal.
- If the verified Google email already belongs to an email/password account, links that account to the Google subject.

## Important
- Never commit `GOOGLE_CLIENT_SECRET` or any API secret to GitHub.
- This patch script checks expected source anchors and stops if the repository files differ, rather than blindly overwriting unrelated code.
- `npm run check` performs syntax checks only; it does not prove the deployed OAuth flow works.
