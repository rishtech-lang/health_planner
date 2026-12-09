# Deploy BODYXP

Google sign-in needs the Node server. GitHub Pages only serves the static files.

1. Open Render and choose **New → Blueprint**.
2. Connect the public repository https://github.com/rishtech-lang/health_planner and deploy the main branch. Render reads render.yaml.
3. When asked, enter the Google OAuth Client ID and Client Secret. Keep the secret in Render's secret field; do not add it to GitHub files.
4. In Google Cloud Console, add this Authorized redirect URI to the OAuth client:

   https://rishtech-lang-health-planner.onrender.com/auth/google/callback

5. Finish the Render deployment. Render generates SESSION_SECRET automatically. Check the service health at /api/health.

Then open the GitHub Pages sign-in page and choose **Sign in with Google**. Google sign-in and the app continue on the Render host so the server session works.
