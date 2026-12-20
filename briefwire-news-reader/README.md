# BriefWire — Personal Cyber, AI & Tech News Reader

A zero-cost, single-user Progressive Web App (PWA) that automatically fetches curated cybersecurity, AI, and technology news every **4 hours**, strips page clutter, summarises every story into a concise **IEEE-abstract card** (*Overview → Details with verified numbers → Conclusion*), and ranks quick industry news above summarised deep dives.

---

## Quick Setup (5 Minutes)

### Step 1: Push to GitHub
1. Unzip `briefwire-news-reader.zip`.
2. Create a new repository on GitHub (choose **Private** if hosting on Cloudflare Pages, or **Public** if hosting on GitHub Pages).
3. Push the files:
   ```bash
   cd briefwire-news-reader
   git init
   git add .
   git commit -m "Initial BriefWire setup"
   git branch -M main
   git remote add origin https://github.com/<your-username>/<your-repo>.git
   git push -u origin main
   ```

### Step 2: Add Your Free Gemini API Key (Recommended)
BriefWire works **even without an API key** (via its offline extractive summariser), but adding a free Google AI Studio key unlocks clean, rewritten IEEE abstracts:
1. Generate a free API key at [Google AI Studio](https://aistudio.google.com/apikey) (no credit card required for the free tier).
2. In your GitHub repository, open **Settings → Secrets and variables → Actions → New repository secret**.
3. Name: `GEMINI_API_KEY`, Value: your API key.

### Step 3: Enable Automated 4-Hour Updates
1. In your GitHub repository, go to **Settings → Actions → General → Workflow permissions** and confirm **Read and write permissions** is enabled.
2. Open the **Actions** tab, select **Update BriefWire News**, and click **Run workflow** once to populate live articles immediately.

### Step 4: Go Live (Pick One Free Host)

#### Option A: Cloudflare Pages (Recommended — Works with Private Repos)
1. Log in to [Cloudflare Dashboard](https://dash.cloudflare.com/) → **Workers & Pages → Create → Pages → Connect to Git**.
2. Select your private GitHub repository.
3. Configure build settings:
   * **Framework preset:** `None`
   * **Build command:** *(leave empty)*
   * **Build output directory:** `docs`
4. Click **Save and Deploy**. Cloudflare automatically redeploys your `*.pages.dev` URL every time GitHub Actions pushes a 4-hour update.

#### Option B: GitHub Pages (Single Account — Public Repo)
1. In your public GitHub repository, go to **Settings → Pages**.
2. Set **Source** to **Deploy from a branch**, Branch: `main`, Folder: `/docs`, and click **Save**.
3. Your reader goes live at `https://<your-username>.github.io/<your-repo>/`.

### Step 5: Install on Your Phone
Open your live URL in Safari (iPhone) or Chrome (Android), tap **Share → Add to Home Screen** (or **Install App**), and launch BriefWire like a native app.

---

## Customising Feeds & Filters
* **Add/remove news outlets:** Edit `config/feeds.json` directly on GitHub. Set `"enabled": false` to mute any source or adjust `"max_per_day"` to control volume.
* **Tune noise blocking:** Edit `config/filters.json` to add blocked title keywords, boilerplate patterns, or adjust the `deep_dive_word_threshold` (default: `1800` words).
* **Change Gemini model:** Edit `GEMINI_MODEL` in `.github/workflows/update-news.yml` (default: `gemini-3.1-flash-lite`).

## Running Locally & Testing
```bash
pip install -r requirements.txt
python -m unittest discover -s scripts -v
python scripts/fetch_and_summarise.py
python -m http.server 8000 --directory docs
```
