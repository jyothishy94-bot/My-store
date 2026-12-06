import zlib from 'zlib';

function extractFileFromZip(zipBuf, targetSuffix) {
  // Find End of Central Directory (EOCD) signature 0x06054b50 from the end of buffer
  let eocdOffset = -1;
  for (let i = zipBuf.length - 22; i >= Math.max(0, zipBuf.length - 65557); i--) {
    if (zipBuf.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset === -1) return null;

  const totalEntries = zipBuf.readUInt16LE(eocdOffset + 10);
  let cdOffset = zipBuf.readUInt32LE(eocdOffset + 16);

  for (let i = 0; i < totalEntries; i++) {
    if (cdOffset + 46 > zipBuf.length) break;
    if (zipBuf.readUInt32LE(cdOffset) !== 0x02014b50) break;

    const method = zipBuf.readUInt16LE(cdOffset + 10);
    const compSize = zipBuf.readUInt32LE(cdOffset + 20);
    const nameLen = zipBuf.readUInt16LE(cdOffset + 28);
    const extraLen = zipBuf.readUInt16LE(cdOffset + 30);
    const commentLen = zipBuf.readUInt16LE(cdOffset + 32);
    const localHeaderOffset = zipBuf.readUInt32LE(cdOffset + 42);
    const fileName = zipBuf.toString('utf8', cdOffset + 46, cdOffset + 46 + nameLen);

    if (fileName.endsWith(targetSuffix)) {
      const localNameLen = zipBuf.readUInt16LE(localHeaderOffset + 26);
      const localExtraLen = zipBuf.readUInt16LE(localHeaderOffset + 28);
      const dataStart = localHeaderOffset + 30 + localNameLen + localExtraLen;
      const dataEnd = dataStart + compSize;

      if (dataEnd <= zipBuf.length) {
        const slice = zipBuf.subarray(dataStart, dataEnd);
        if (method === 0) return slice;
        if (method === 8) return zlib.inflateRawSync(slice);
      }
    }
    cdOffset += 46 + nameLen + extraLen + commentLen;
  }
  return null;
}

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const { passcode, action, id, title, lang, code, board, libraries, runId } = req.body || {};
  const expectedPass = (process.env.VAULT_PASSCODE || '').trim();

  if (!expectedPass) {
    return res.status(500).json({ error: 'VAULT_PASSCODE is not set in Vercel Environment Variables.' });
  }

  if (!passcode || String(passcode).trim() !== expectedPass) {
    return res.status(401).json({ error: 'Wrong password! Please check and try again.' });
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
    const repoInfoResp = await fetch(`https://api.github.com/repos/${owner}/${repo}`, {
      headers,
      cache: 'no-store'
    });
    if (!repoInfoResp.ok) {
      return res.status(repoInfoResp.status).json({
        error: `Cannot access github.com/${owner}/${repo} (HTTP ${repoInfoResp.status}). Check Vercel variables & token.`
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

      const payload = {
        title: title || 'Untitled',
        lang: lang || 'text',
        code: code || '',
        updatedAt: Date.now()
      };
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

    // 4. TRIGGER COMPILE ON GITHUB ACTIONS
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
      return res.status(200).json({ ok: true, startedAt: Date.now() });
    }

    // 5. CHECK LATEST BUILD STATUS
    if (action === 'build_status') {
      const runsResp = await fetch(
        `https://api.github.com/repos/${owner}/${repo}/actions/workflows/compile.yml/runs?per_page=5&t=${Date.now()}`,
        { headers, cache: 'no-store' }
      );
      if (!runsResp.ok) throw new Error(await runsResp.text());
      const runsData = await runsResp.json();
      const latest = (runsData.workflow_runs || [])[0];
      if (!latest) return res.status(200).json({ status: 'waiting' });
      return res.status(200).json({
        runId: latest.id,
        status: latest.status,
        conclusion: latest.conclusion,
        htmlUrl: latest.html_url
      });
    }

    // 6. DOWNLOAD & EXTRACT .BIN DIRECTLY FROM GITHUB ARTIFACT
    if (action === 'get_bin') {
      const artResp = await fetch(
        `https://api.github.com/repos/${owner}/${repo}/actions/runs/${runId}/artifacts?t=${Date.now()}`,
        { headers, cache: 'no-store' }
      );
      if (!artResp.ok) throw new Error(await artResp.text());
      const artData = await artResp.json();
      const artifact = (artData.artifacts || [])[0];
      if (!artifact) {
        return res.status(404).json({ error: 'No compiled binary artifact found (check code for C++ syntax errors).' });
      }

      // Handle GitHub 302 redirect manually so Authorization header is not leaked to Azure Blob
      const redirectResp = await fetch(artifact.archive_download_url, {
        headers,
        redirect: 'manual'
      });

      let zipResp;
      if (redirectResp.status >= 300 && redirectResp.status < 400) {
        const signedUrl = redirectResp.headers.get('location');
        if (!signedUrl) throw new Error('GitHub redirect missing location header');
        zipResp = await fetch(signedUrl);
      } else if (redirectResp.ok) {
        zipResp = redirectResp;
      } else {
        throw new Error(`Artifact download error (HTTP ${redirectResp.status})`);
      }

      if (!zipResp.ok) throw new Error(`Failed to fetch zip archive (HTTP ${zipResp.status})`);
      const zipBuffer = Buffer.from(await zipResp.arrayBuffer());

      const binFile =
        extractFileFromZip(zipBuffer, 'app.bin') ||
        extractFileFromZip(zipBuffer, 'sketch.ino.bin') ||
        extractFileFromZip(zipBuffer, '.bin') ||
        extractFileFromZip(zipBuffer, '.hex');
      if (!binFile) {
        return res.status(404).json({ error: 'Binary file not found inside zip archive.' });
      }

      return res.status(200).json({
        ok: true,
        binBase64: binFile.toString('base64'),
        size: binFile.length
      });
    }

    return res.status(400).json({ error: 'Invalid action' });
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
                           }
