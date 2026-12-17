# Deploying QuantumShield Live for Free

QuantumShield can be run locally as a standalone GUI window OR deployed live on the internet for **$0/month** using any of the options below.

---

## Option 1: GitHub Pages (100% Free Forever, Zero Credit Card, Instant)
Already pre-configured in `.github/workflows/deploy-pages.yml`.

1. Push your latest code to GitHub:
   ```powershell
   git add .
   git commit -m "Add full QuantumShield GUI and deployment config"
   git push
   ```
2. Open your repository on GitHub (`Yadavmayank12/quantumshield`).
3. Go to **Settings -> Pages -> Build and deployment -> Source** and select **GitHub Actions**.
4. Wait ~30 seconds for the **Deploy QuantumShield GUI to GitHub Pages** workflow to finish.
5. Your live public URL will be:
   `https://yadavmayank12.github.io/quantumshield/`

---

## Option 2: Render.com (Free Full-Stack Python Backend + GUI)
Runs the live Python `/api/scan` server + interactive GUI. Already pre-configured in `render.yaml`.

1. Push your code to GitHub (`git push`).
2. Sign in to [https://render.com](https://render.com) with your GitHub account (no credit card required for Free Web Services).
3. Click **New + -> Blueprint** (or **New Web Service**) and select `Yadavmayank12/quantumshield`.
4. Render automatically reads `render.yaml` and runs:
   - Build: `pip install -e .`
   - Start: `python -m quantumshield ui --host 0.0.0.0 --no-browser`
5. You get a live public HTTPS link like `https://quantumshield.onrender.com`.

---

## Option 3: Hugging Face Spaces (Free Docker Hosting, Always Fast)
Already pre-configured in `Dockerfile` (listening on port `7860`).

1. Go to [https://huggingface.co/new-space](https://huggingface.co/new-space).
2. Choose **Docker** as the Space SDK and **Free CPU** hardware.
3. Push this repository (or upload the files including `Dockerfile`, `quantumshield/`, `index.html`, and `pyproject.toml`).
4. Your live app runs automatically on `https://huggingface.co/spaces/<your-user>/quantumshield`.

---

## Running Locally as a Standalone Window
Double-click `launch_gui.bat` or run:
```powershell
python -m quantumshield gui
```
Or launch in your normal browser:
```powershell
python -m quantumshield ui --port 8080
```
