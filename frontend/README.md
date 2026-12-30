# BlueTeamX Frontend

React + TypeScript + Vite SOC dashboard.

## Local development

```powershell
npm install
Copy-Item .env.example .env
npm run dev
```

Set `VITE_API_BASE_URL` to the FastAPI backend URL. The frontend can render its disconnected state without the API, but live metrics and alerts require the backend.

## Vercel

Import the GitHub repository and set **Root Directory** to `frontend`. Framework preset: Vite. Build command: `npm run build`. Output directory: `dist`.

Add environment variable `VITE_API_BASE_URL` with the deployed backend URL, then redeploy.
