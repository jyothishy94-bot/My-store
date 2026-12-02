export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });

  const { passcode, action, id, title, lang, code, board, libraries } = req.body || {};
  if (!passcode || passcode !== process.env.VAULT_PASSCODE) {
    return res.status(401).json({ error: 'Wrong passcode.' });
  }

  const owner = (process.env.GITHUB_OWNER || '').trim();
  const repo = (process.env.GITHUB_REPO || '').trim();
  const token = (process.env.GITHUB_TOKEN || '').trim();

  if (!owner || !repo || !token) {
    return res.status(500).json({ error: 'Missing GITHUB_OWNER, GITHUB_REPO, or GITHUB_TOKEN in Vercel.' });
  }

  const headers = {
    Authorization: `Bearer ${token}`,
    Accept: 'application/vnd.github+json',
    'Content-Type': 'application/json',
    'X-GitHub-Api-Version': '2022-11-28'
  };

  try {
    // Verify repo access & get default branch (main vs master)
    const repoInfoResp = await fetch(`https://api.github.com/repos/${owner}/${repo}`, { headers, cache: 'no-store' });
    if (!repoInfoResp.ok) {
      return res.status(repoInfoResp.status).json({
        error: `Cannot access github.com/${owner}/${repo} (${repoInfoResp.status}). Check GITHUB_OWNER, GITHUB_REPO, and Token permissions in Vercel.`
      });
    }
    const repoInfo = await repoInfoResp.json();
    const branch = repoInfo.default_branch || 'main';

    // 1. LIST ALL SAVED DOCUMENTS
    if (action === 'list') {
      const r = await fetch(
        `https://api.github.com/repos/${owner}/${repo}/contents/vault_docs?ref=${branch}&t=${Date.now()}`,
        { headers, cache: 'no-store' }
      );
      if (r.status === 404) return res.status(200).json({ docs: [] });
      if (!r.ok) throw new Error(await r.text());
      const files = await r.json();
      const jsonFiles = Array.isArray(files) ? files.filter((f) => f.name.endsWith('.json')) : [];

      const docs = await Promise.all(
        jsonFiles.map(async (f) => {
          const fr = await fetch(`${f.url}&t=${Date.now()}`, { headers, cache: 'no-store' });
          const fd = await fr.json();
          const parsed = JSON.parse(Buffer.from(fd.content, 'base64').toString('utf8'));
          return { ...parsed, id: f.name.replace('.json', ''), sha: fd.sha };
        })
      );
      docs.sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));
      return res.status(200).json({ docs });
    }

    // 2. SAVE OR UPDATE DOCUMENT
    if (action === 'save') {
      const docId = id || `doc_${Date.now()}`;
      const path = `vault_docs/${docId}.json`;
      let sha;
      const check = await fetch(
        `https://api.github.com/repos/${owner}/${repo}/contents/${path}?ref=${branch}&t=${Date.now()}`,
        { headers, cache: 'no-store' }
      );
      if (check.ok) {
        const existing = await check.json();
        sha = existing.sha;
      }

      const payload = { title: title || 'Untitled', lang: lang || 'text', code: code || '', updatedAt: Date.now() };
      const putResp = await fetch(`https://api.github.com/repos/${owner}/${repo}/contents/${path}`, {
        method: 'PUT',
        headers,
        body: JSON.stringify({
          message: `Save ${payload.title}`,
          branch,
          content: Buffer.from(JSON.stringify(payload, null, 2), 'utf8').toString('base64'),
          ...(sha ? { sha } : {})
        })
      });
      if (!putResp.ok) throw new Error(await putResp.text());
      return res.status(200).json({ ok: true, id: docId });
    }

    // 3. DELETE DOCUMENT
    if (action === 'delete') {
      const path = `vault_docs/${id}.json`;
      const check = await fetch(
        `https://api.github.com/repos/${owner}/${repo}/contents/${path}?ref=${branch}&t=${Date.now()}`,
        { headers, cache: 'no-store' }
      );
      if (!check.ok) return res.status(200).json({ ok: true });
      const existing = await check.json();

      const delResp = await fetch(`https://api.github.com/repos/${owner}/${repo}/contents/${path}`, {
        method: 'DELETE',
        headers,
        body: JSON.stringify({ message: `Delete ${id}`, branch, sha: existing.sha })
      });
      if (!delResp.ok) throw new Error(await delResp.text());
      return res.status(200).json({ ok: true });
    }

    // 4. COMPILE C++ / INO TO .BIN VIA GITHUB ACTIONS
    if (action === 'compile') {
      const safeName = (title || 'firmware').replace(/[^a-zA-Z0-9_-]/g, '_');
      const ghResp = await fetch(
        `https://api.github.com/repos/${owner}/${repo}/actions/workflows/compile.yml/dispatches`,
        {
          method: 'POST',
          headers,
          body: JSON.stringify({
            ref: branch,
            inputs: {
              code_b64: Buffer.from(code || '', 'utf8').toString('base64'),
              board: board || 'esp32:esp32:esp32',
              libraries: libraries || '',
              filename: safeName
            }
          })
        }
      );
      if (!ghResp.ok) throw new Error(await ghResp.text());
      return res.status(200).json({
        ok: true,
        actionsUrl: `https://github.com/${owner}/${repo}/actions/workflows/compile.yml`
      });
    }

    return res.status(400).json({ error: 'Invalid action' });
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
}
