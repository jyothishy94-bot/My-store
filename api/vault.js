import zlib from 'zlib';
import crypto from 'crypto';

export const config = {
  api: {
    bodyParser: false
  }
};

function getAesKey(passcode) {
  return crypto.createHash('sha256').update(String(passcode)).digest();
}

function encryptText(plainText, passcode) {
  const text = String(plainText || '');
  if (!text) return '';
  if (text.startsWith('ENC_V1:')) return text;
  const key = getAesKey(passcode);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return 'ENC_V1:' + Buffer.concat([iv, tag, encrypted]).toString('base64');
}

function decryptText(storedText, passcode) {
  const text = String(storedText || '');
  if (!text.startsWith('ENC_V1:')) return text;
  try {
    const raw = Buffer.from(text.slice(7), 'base64');
    const iv = raw.subarray(0, 12);
    const tag = raw.subarray(12, 28);
    const ciphertext = raw.subarray(28);
    const key = getAesKey(passcode);
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
  } catch {
    return text;
  }
}

function readRawBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function extractFileFromZip(zipBuf, targetSuffix) {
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
  const expectedPass = (process.env.VAULT_PASSCODE || '').trim();
  const owner = (process.env.GITHUB_OWNER || '').trim();
  const repo = (process.env.GITHUB_REPO || '').trim();
  const token = (process.env.GITHUB_TOKEN || '').trim();

  if (!expectedPass || !owner || !repo || !token) {
    return res.status(500).json({ error: 'Missing Vercel Environment Variables.' });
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
        error: `Cannot access github.com/${owner}/${repo} (HTTP ${repoInfoResp.status}).`
      });
    }
    const repoInfo = await repoInfoResp.json();
    const branch = repoInfo.default_branch || 'main';

    // STREAMING MEDIA DOWNLOAD / PLAYBACK (GET)
    if (req.method === 'GET') {
      const { passcode, assetId, mime } = req.query || {};
      if (!passcode || String(passcode).trim() !== expectedPass) {
        return res.status(401).send('Unauthorized');
      }
      const mediaPath = decodeURIComponent(String(assetId || ''));
      const rawResp = await fetch(
        `https://api.github.com/repos/${owner}/${repo}/contents/${mediaPath}?ref=${branch}`,
        {
          headers: {
            Authorization: `Bearer ${token}`,
            Accept: 'application/vnd.github.raw+json',
            'X-GitHub-Api-Version': '2022-11-28'
          }
        }
      );
      if (!rawResp.ok) return res.status(rawResp.status).send('Media not found');
      const buf = Buffer.from(await rawResp.arrayBuffer());
      res.setHeader('Content-Type', mime || rawResp.headers.get('content-type') || 'application/octet-stream');
      res.setHeader('Cache-Control', 'private, max-age=3600');
      return res.status(200).send(buf);
    }

    if (req.method !== 'POST') {
      return res.status(405).json({ error: 'Method not allowed' });
    }

    // DIRECT BINARY STREAM UPLOAD FROM EXISTING index.html (POST ?action=media_stream)
    if (req.query && req.query.action === 'media_stream') {
      const qPass = String(req.query.passcode || '').trim();
      if (qPass !== expectedPass) {
        return res.status(401).json({ error: 'Unauthorized upload' });
      }
      const mediaPath = decodeURIComponent(String(req.query.mediaPath || ''));
      const rawBuf = await readRawBody(req);
      if (!rawBuf.length) {
        return res.status(400).json({ error: 'Empty file uploaded' });
      }

      const putResp = await fetch(`https://api.github.com/repos/${owner}/${repo}/contents/${mediaPath}`, {
        method: 'PUT',
        headers,
        body: JSON.stringify({
          message: `Upload ${mediaPath}`,
          branch,
          content: rawBuf.toString('base64')
        })
      });
      if (!putResp.ok) {
        return res.status(putResp.status).json({ error: await putResp.text() });
      }
      return res.status(200).json({ id: mediaPath });
    }

    // STANDARD JSON API CALLS
    const rawJsonBuf = await readRawBody(req);
    const body = rawJsonBuf.length ? JSON.parse(rawJsonBuf.toString('utf8')) : {};
    const {
      passcode, action, id, title, lang, code, board, libraries, runId,
      assetName, mimeType, fileSize, assetId
    } = body;

    if (!passcode || String(passcode).trim() !== expectedPass) {
      return res.status(401).json({ error: 'Wrong password! Please check and try again.' });
    }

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
          return {
            ...parsed,
            title: decryptText(parsed.title, expectedPass),
            code: parsed.isMedia ? '' : decryptText(parsed.code, expectedPass),
            id: f.name.replace('.json', ''),
            sha: fd.sha
          };
        })
      );
      docs.sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));
      return res.status(200).json({ docs });
    }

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
        code: encryptText(code || '', expectedPass),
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

    if (action === 'media_upload_init') {
      const safeAssetName = `${Date.now()}_${(assetName || 'file.bin').replace(/[^a-zA-Z0-9._-]/g, '_')}`;
      const mediaPath = `vault_media/${safeAssetName}`;
      return res.status(200).json({
        ok: true,
        uploadUrl: `/api/vault?action=media_stream&passcode=${encodeURIComponent(expectedPass)}&mediaPath=${encodeURIComponent(mediaPath)}`,
        token: 'same-origin',
        safeAssetName
      });
    }

    if (action === 'media_save_meta') {
      const docId = `media_${Date.now()}`;
      const path = `vault_docs/${docId}.json`;
      const payload = {
        title: title || assetName || 'Media File',
        lang: lang || 'media',
        isMedia: true,
        assetId: assetId,
        assetName: assetName || '',
        mimeType: mimeType || 'application/octet-stream',
        fileSize: fileSize || 0,
        updatedAt: Date.now()
      };
      const putResp = await fetch(`https://api.github.com/repos/${owner}/${repo}/contents/${path}`, {
        method: 'PUT',
        headers,
        body: JSON.stringify({
          message: `Add media ${payload.title}`,
          branch,
          content: Buffer.from(JSON.stringify(payload, null, 2), 'utf8').toString('base64')
        })
      });
      if (!putResp.ok) throw new Error(await putResp.text());
      return res.status(200).json({ ok: true, id: docId, doc: { ...payload, id: docId } });
    }

    if (action === 'media_get_url') {
      return res.status(200).json({
        ok: true,
        url: `/api/vault?passcode=${encodeURIComponent(expectedPass)}&assetId=${encodeURIComponent(assetId)}`
      });
    }

    if (action === 'delete') {
      const path = `vault_docs/${id}.json`;
      const check = await fetch(
        `https://api.github.com/repos/${owner}/${repo}/contents/${path}?ref=${branch}&t=${Date.now()}`,
        { headers, cache: 'no-store' }
      );
      if (!check.ok) return res.status(200).json({ ok: true });
      const existing = await check.json();

      try {
        const parsed = JSON.parse(Buffer.from(existing.content, 'base64').toString('utf8'));
        if (parsed.isMedia && parsed.assetId) {
          const mCheck = await fetch(
            `https://api.github.com/repos/${owner}/${repo}/contents/${parsed.assetId}?ref=${branch}`,
            { headers }
          );
          if (mCheck.ok) {
            const mInfo = await mCheck.json();
            await fetch(`https://api.github.com/repos/${owner}/${repo}/contents/${parsed.assetId}`, {
              method: 'DELETE',
              headers,
              body: JSON.stringify({ message: `Delete ${parsed.title}`, branch, sha: mInfo.sha })
            });
          }
        }
      } catch {}

      const delResp = await fetch(`https://api.github.com/repos/${owner}/${repo}/contents/${path}`, {
        method: 'DELETE',
        headers,
        body: JSON.stringify({ message: `Delete ${id}`, branch, sha: existing.sha })
      });
      if (!delResp.ok) throw new Error(await delResp.text());
      return res.status(200).json({ ok: true });
    }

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

    if (action === 'get_bin') {
      const artResp = await fetch(
        `https://api.github.com/repos/${owner}/${repo}/actions/runs/${runId}/artifacts?t=${Date.now()}`,
        { headers, cache: 'no-store' }
      );
      if (!artResp.ok) throw new Error(await artResp.text());
      const artData = await artResp.json();
      const artifact = (artData.artifacts || [])[0];
      if (!artifact) {
        return res.status(404).json({ error: 'No compiled binary artifact found.' });
      }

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

      const mergedFile = extractFileFromZip(zipBuffer, 'merged_firmware.bin');
      const appFile = extractFileFromZip(zipBuffer, 'app.bin') || extractFileFromZip(zipBuffer, 'sketch.ino.bin') || extractFileFromZip(zipBuffer, '.bin');
      const bootFile = extractFileFromZip(zipBuffer, 'sketch.ino.bootloader.bin');
      const partFile = extractFileFromZip(zipBuffer, 'sketch.ino.partitions.bin');

      const primary = mergedFile || appFile;
      if (!primary) {
        return res.status(404).json({ error: 'Binary file not found inside zip archive.' });
      }

      return res.status(200).json({
        ok: true,
        binBase64: primary.toString('base64'),
        size: primary.length,
        isMerged: Boolean(mergedFile),
        appBase64: appFile ? appFile.toString('base64') : null,
        bootBase64: bootFile ? bootFile.toString('base64') : null,
        partBase64: partFile ? partFile.toString('base64') : null
      });
    }

    return res.status(400).json({ error: 'Invalid action' });
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
        }
              
