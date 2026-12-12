import zlib from 'zlib';
import crypto from 'crypto';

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

async function getOrCreateMediaRelease(owner, repo, branch, headers) {
  const tag = 'vault-media-storage';
  const getResp = await fetch(
    `https://api.github.com/repos/${owner}/${repo}/releases/tags/${tag}?t=${Date.now()}`,
    { headers, cache: 'no-store' }
  );
  if (getResp.ok) return await getResp.json();

  const createResp = await fetch(`https://api.github.com/repos/${owner}/${repo}/releases`, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      tag_name: tag,
      target_commitish: branch,
      name: 'CodeVault Large Media Storage',
      body: 'Storage for CodeVault files and folders larger than 95 MB.',
      draft: false,
      prerelease: true
    })
  });
  if (!createResp.ok) throw new Error('Could not create GitHub Release storage: ' + (await createResp.text()));
  return await createResp.json();
}

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const {
    passcode, action, id, title, newTitle, lang, code, board, libraries, runId,
    assetName, mimeType, fileSize, mediaPath, mediaSha, assetId, storageMode,
    folderId, folderName, folderFiles, treeEntries
  } = req.body || {};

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

    // 1. LIST ALL SAVED DOCUMENTS, MEDIA & FOLDERS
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
            code: (parsed.isMedia || parsed.isFolder) ? '' : decryptText(parsed.code, expectedPass),
            id: f.name.replace('.json', ''),
            sha: fd.sha
          };
        })
      );
      docs.sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));
      return res.status(200).json({ docs });
    }

    // 2. RENAME ANY DOCUMENT, MEDIA FILE, OR FOLDER
    if (action === 'rename') {
      const cleanNew = String(newTitle || '').trim();
      if (!cleanNew) return res.status(400).json({ error: 'New file name cannot be empty.' });

      const path = `vault_docs/${id}.json`;
      const check = await fetch(
        `https://api.github.com/repos/${owner}/${repo}/contents/${path}?ref=${branch}&t=${Date.now()}`,
        { headers, cache: 'no-store' }
      );
      if (!check.ok) return res.status(404).json({ error: 'Item not found in vault.' });
      const existing = await check.json();
      const parsed = JSON.parse(Buffer.from(existing.content, 'base64').toString('utf8'));

      const updatedPayload = {
        ...parsed,
        title: cleanNew,
        updatedAt: Date.now()
      };

      const putResp = await fetch(`https://api.github.com/repos/${owner}/${repo}/contents/${path}`, {
        method: 'PUT',
        headers,
        body: JSON.stringify({
          message: `Rename to ${cleanNew}`,
          branch,
          content: Buffer.from(JSON.stringify(updatedPayload, null, 2), 'utf8').toString('base64'),
          sha: existing.sha
        })
      });
      if (!putResp.ok) throw new Error(await putResp.text());
      return res.status(200).json({ ok: true, id, title: cleanNew });
    }

    // 3. ENCRYPT & SAVE OR UPDATE TEXT/CODE DOCUMENT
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

    // 4. PREPARE DIRECT MEDIA UPLOAD
    if (action === 'media_upload_init') {
      const safeName = `${Date.now()}_${(assetName || 'file.bin').replace(/[^a-zA-Z0-9._-]/g, '_')}`;
      const sizeNum = Number(fileSize || 0);

      if (sizeNum > 95 * 1024 * 1024) {
        const release = await getOrCreateMediaRelease(owner, repo, branch, headers);
        const uploadBase = release.upload_url.replace(/\{.*$/, '');
        return res.status(200).json({
          ok: true,
          storageMode: 'release',
          releaseId: release.id,
          uploadUrl: `${uploadBase}?name=${encodeURIComponent(safeName)}`,
          token,
          safeName
        });
      }

      const targetPath = `vault_media/${safeName}`;
      return res.status(200).json({
        ok: true,
        storageMode: 'contents',
        apiUrl: `https://api.github.com/repos/${owner}/${repo}/contents/${targetPath}`,
        branch,
        token,
        mediaPath: targetPath,
        safeName
      });
    }

    // 4B. PREPARE ATOMIC MULTI-FILE FOLDER UPLOAD (GIT BLOBS + SINGLE TREE COMMIT)
    if (action === 'folder_upload_init') {
      const newFolderId = `folder_${Date.now()}`;
      return res.status(200).json({
        ok: true,
        folderId: newFolderId,
        blobsApiUrl: `https://api.github.com/repos/${owner}/${repo}/git/blobs`,
        baseDir: `vault_folders/${newFolderId}`,
        token
      });
    }

    // 4C. COMMIT ALL UPLOADED FOLDER BLOBS + METADATA IN ONE SINGLE ATOMIC GIT COMMIT
    if (action === 'folder_commit_tree') {
      const docId = folderId || `folder_${Date.now()}`;
      const metaPath = `vault_docs/${docId}.json`;

      const metaPayload = {
        title: folderName || 'Uploaded Folder',
        lang: 'folder',
        isFolder: true,
        storageMode: storageMode || 'git_tree',
        baseDir: `vault_folders/${docId}`,
        assetId: assetId || '',
        fileCount: Array.isArray(folderFiles) ? folderFiles.length : 0,
        fileSize: Number(fileSize || 0),
        files: Array.isArray(folderFiles) ? folderFiles : [],
        updatedAt: Date.now()
      };

      // If stored as single >95MB zip release asset, just save metadata JSON
      if (storageMode === 'release') {
        const putResp = await fetch(`https://api.github.com/repos/${owner}/${repo}/contents/${metaPath}`, {
          method: 'PUT',
          headers,
          body: JSON.stringify({
            message: `Add large folder ${metaPayload.title}`,
            branch,
            content: Buffer.from(JSON.stringify(metaPayload, null, 2), 'utf8').toString('base64')
          })
        });
        if (!putResp.ok) throw new Error(await putResp.text());
        return res.status(200).json({ ok: true, id: docId, doc: { ...metaPayload, id: docId } });
      }

      // Create metadata blob
      const metaBlobResp = await fetch(`https://api.github.com/repos/${owner}/${repo}/git/blobs`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          content: Buffer.from(JSON.stringify(metaPayload, null, 2), 'utf8').toString('base64'),
          encoding: 'base64'
        })
      });
      if (!metaBlobResp.ok) throw new Error(await metaBlobResp.text());
      const metaBlob = await metaBlobResp.json();

      // Get current branch HEAD commit & tree SHA
      const refResp = await fetch(
        `https://api.github.com/repos/${owner}/${repo}/git/refs/heads/${branch}?t=${Date.now()}`,
        { headers, cache: 'no-store' }
      );
      if (!refResp.ok) throw new Error(await refResp.text());
      const refData = await refResp.json();
      const latestCommitSha = refData.object.sha;

      const commitResp = await fetch(
        `https://api.github.com/repos/${owner}/${repo}/git/commits/${latestCommitSha}`,
        { headers }
      );
      if (!commitResp.ok) throw new Error(await commitResp.text());
      const commitData = await commitResp.json();
      const baseTreeSha = commitData.tree.sha;

      // Build new Git tree with all folder files + metadata file
      const fullTree = (Array.isArray(treeEntries) ? treeEntries : []).map((entry) => ({
        path: entry.path,
        mode: '100644',
        type: 'blob',
        sha: entry.sha
      }));
      fullTree.push({
        path: metaPath,
        mode: '100644',
        type: 'blob',
        sha: metaBlob.sha
      });

      const newTreeResp = await fetch(`https://api.github.com/repos/${owner}/${repo}/git/trees`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          base_tree: baseTreeSha,
          tree: fullTree
        })
      });
      if (!newTreeResp.ok) throw new Error(await newTreeResp.text());
      const newTree = await newTreeResp.json();

      // Create single commit & fast-forward branch ref
      const newCommitResp = await fetch(`https://api.github.com/repos/${owner}/${repo}/git/commits`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          message: `Upload folder ${metaPayload.title} (${metaPayload.fileCount} files)`,
          tree: newTree.sha,
          parents: [latestCommitSha]
        })
      });
      if (!newCommitResp.ok) throw new Error(await newCommitResp.text());
      const newCommit = await newCommitResp.json();

      const updateRefResp = await fetch(
        `https://api.github.com/repos/${owner}/${repo}/git/refs/heads/${branch}`,
        {
          method: 'PATCH',
          headers,
          body: JSON.stringify({ sha: newCommit.sha, force: false })
        }
      );
      if (!updateRefResp.ok) throw new Error(await updateRefResp.text());

      return res.status(200).json({ ok: true, id: docId, doc: { ...metaPayload, id: docId } });
    }

    // 4D. LOOK UP UPLOADED RELEASE ASSET ID BY NAME
    if (action === 'media_release_lookup') {
      const release = await getOrCreateMediaRelease(owner, repo, branch, headers);
      const assetsResp = await fetch(
        `https://api.github.com/repos/${owner}/${repo}/releases/${release.id}/assets?per_page=100&t=${Date.now()}`,
        { headers, cache: 'no-store' }
      );
      if (!assetsResp.ok) throw new Error(await assetsResp.text());
      const assets = await assetsResp.json();
      const found = (Array.isArray(assets) ? assets : []).find((a) => a.name === assetName);
      if (!found) {
        return res.status(404).json({ error: 'Large upload did not finish on GitHub Releases. Please retry.' });
      }
      return res.status(200).json({ ok: true, assetId: found.id });
    }

    // 5. SAVE MEDIA METADATA RECORD
    if (action === 'media_save_meta') {
      const docId = `media_${Date.now()}`;
      const path = `vault_docs/${docId}.json`;
      const payload = {
        title: title || assetName || 'Media File',
        lang: lang || 'media',
        isMedia: true,
        storageMode: storageMode || 'contents',
        mediaPath: mediaPath || '',
        mediaSha: mediaSha || '',
        assetId: assetId || '',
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

    // 6. PROVIDE DIRECT DOWNLOAD URL
    if (action === 'media_get_url') {
      if (storageMode === 'release' && assetId) {
        const assetResp = await fetch(
          `https://api.github.com/repos/${owner}/${repo}/releases/assets/${assetId}`,
          {
            headers: {
              Authorization: `Bearer ${token}`,
              Accept: 'application/octet-stream',
              'X-GitHub-Api-Version': '2022-11-28'
            },
            redirect: 'manual'
          }
        );
        if (assetResp.status >= 300 && assetResp.status < 400) {
          return res.status(200).json({
            ok: true,
            storageMode: 'release',
            signedUrl: assetResp.headers.get('location')
          });
        }
        throw new Error(`Could not get download link for large file (HTTP ${assetResp.status})`);
      }

      const resolvedPath = mediaPath || '';
      return res.status(200).json({
        ok: true,
        storageMode: 'contents',
        apiUrl: `https://api.github.com/repos/${owner}/${repo}/contents/${resolvedPath}?ref=${branch}`,
        token
      });
    }

    // 7. DELETE DOCUMENT, MEDIA FILE, OR ENTIRE FOLDER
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
        if (parsed.storageMode === 'release' && parsed.assetId) {
          await fetch(
            `https://api.github.com/repos/${owner}/${repo}/releases/assets/${parsed.assetId}`,
            { method: 'DELETE', headers }
          );
        } else if (parsed.isFolder && Array.isArray(parsed.files)) {
          // Remove folder files + metadata in one atomic tree update
          const refResp = await fetch(
            `https://api.github.com/repos/${owner}/${repo}/git/refs/heads/${branch}?t=${Date.now()}`,
            { headers, cache: 'no-store' }
          );
          const refData = await refResp.json();
          const latestCommitSha = refData.object.sha;
          const commitResp = await fetch(
            `https://api.github.com/repos/${owner}/${repo}/git/commits/${latestCommitSha}`,
            { headers }
          );
          const commitData = await commitResp.json();

          const delTree = parsed.files.map((f) => ({
            path: f.repoPath,
            mode: '100644',
            type: 'blob',
            sha: null
          }));
          delTree.push({ path, mode: '100644', type: 'blob', sha: null });

          const newTreeResp = await fetch(`https://api.github.com/repos/${owner}/${repo}/git/trees`, {
            method: 'POST',
            headers,
            body: JSON.stringify({ base_tree: commitData.tree.sha, tree: delTree })
          });
          const newTree = await newTreeResp.json();
          const newCommitResp = await fetch(`https://api.github.com/repos/${owner}/${repo}/git/commits`, {
            method: 'POST',
       headers,
        body: JSON.stringify({
          message: `Upload folder ${metaPayload.title} (${metaPayload.fileCount} files)`,
          tree: newTree.sha,
          parents: [latestCommitSha]
        })
      });
      if (!newCommitResp.ok) throw new Error(await newCommitResp.text());
      const newCommit = await newCommitResp.json();

      const updateRefResp = await fetch(
        `https://api.github.com/repos/${owner}/${repo}/git/refs/heads/${branch}`,
        {
          method: 'PATCH',
          headers,
          body: JSON.stringify({ sha: newCommit.sha, force: false })
        }
      );
      if (!updateRefResp.ok) throw new Error(await updateRefResp.text());

      return res.status(200).json({ ok: true, id: docId, doc: { ...metaPayload, id: docId } });
    }

    // 4D. LOOK UP UPLOADED RELEASE ASSET ID BY NAME
    if (action === 'media_release_lookup') {
      const release = await getOrCreateMediaRelease(owner, repo, branch, headers);
      const assetsResp = await fetch(
        `https://api.github.com/repos/${owner}/${repo}/releases/${release.id}/assets?per_page=100&t=${Date.now()}`,
        { headers, cache: 'no-store' }
      );
      if (!assetsResp.ok) throw new Error(await assetsResp.text());
      const assets = await assetsResp.json();
      const found = (Array.isArray(assets) ? assets : []).find((a) => a.name === assetName);
      if (!found) {
        return res.status(404).json({ error: 'Large upload did not finish on GitHub Releases. Please retry.' });
      }
      return res.status(200).json({ ok: true, assetId: found.id });
    }

    // 5. SAVE MEDIA METADATA RECORD
    if (action === 'media_save_meta') {
      const docId = `media_${Date.now()}`;
      const path = `vault_docs/${docId}.json`;
      const payload = {
        title: title || assetName || 'Media File',
        lang: lang || 'media',
        isMedia: true,
        storageMode: storageMode || 'contents',
        mediaPath: mediaPath || '',
        mediaSha: mediaSha || '',
        assetId: assetId || '',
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

    // 6. PROVIDE DIRECT DOWNLOAD URL
    if (action === 'media_get_url') {
      if (storageMode === 'release' && assetId) {
        const assetResp = await fetch(
          `https://api.github.com/repos/${owner}/${repo}/releases/assets/${assetId}`,
          {
            headers: {
              Authorization: `Bearer ${token}`,
              Accept: 'application/octet-stream',
              'X-GitHub-Api-Version': '2022-11-28'
            },
            redirect: 'manual'
          }
        );
        if (assetResp.status >= 300 && assetResp.status < 400) {
          return res.status(200).json({
            ok: true,
            storageMode: 'release',
            signedUrl: assetResp.headers.get('location')
          });
        }
        throw new Error(`Could not get download link for large file (HTTP ${assetResp.status})`);
      }

      const resolvedPath = mediaPath || '';
      return res.status(200).json({
        ok: true,
        storageMode: 'contents',
        apiUrl: `https://api.github.com/repos/${owner}/${repo}/contents/${resolvedPath}?ref=${branch}`,
        token
      });
    }

    // 7. DELETE DOCUMENT, MEDIA FILE, OR ENTIRE FOLDER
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
        if (parsed.storageMode === 'release' && parsed.assetId) {
          await fetch(
            `https://api.github.com/repos/${owner}/${repo}/releases/assets/${parsed.assetId}`,
            { method: 'DELETE', headers }
          );
        } else if (parsed.isFolder && Array.isArray(parsed.files)) {
          // Remove folder files + metadata in one atomic tree update
          const refResp = await fetch(
            `https://api.github.com/repos/${owner}/${repo}/git/refs/heads/${branch}?t=${Date.now()}`,
            { headers, cache: 'no-store' }
          );
          const refData = await refResp.json();
          const latestCommitSha = refData.object.sha;
          const commitResp = await fetch(
            `https://api.github.com/repos/${owner}/${repo}/git/commits/${latestCommitSha}`,
            { headers }
          );
          const commitData = await commitResp.json();

          const delTree = parsed.files.map((f) => ({
            path: f.repoPath,
            mode: '100644',
            type: 'blob',
            sha: null
          }));
          delTree.push({ path, mode: '100644', type: 'blob', sha: null });

          const newTreeResp = await fetch(`https://api.github.com/repos/${owner}/${repo}/git/trees`, {
            method: 'POST',
            headers,
            body: JSON.stringify({ base_tree: commitData.tree.sha, tree: delTree })
          });
          const newTree = await newTreeResp.json();
          const newCommitResp = await fetch(`https://api.github.com/repos/${owner}/${repo}/git/commits`, {
            method: 'POST',
            headers,
            body: JSON.stringify({
              message: `Delete folder ${parsed.title}`,
              tree: newTree.sha,
              parents: [latestCommitSha]
            })
          });
          const newCommit = await newCommitResp.json();
          await fetch(`https://api.github.com/repos/${owner}/${repo}/git/refs/heads/${branch}`, {
            method: 'PATCH',
            headers,
            body: JSON.stringify({ sha: newCommit.sha, force: false })
          });
          return res.status(200).json({ ok: true });
        } else if (parsed.isMedia && parsed.mediaPath) {
          let shaToDelete = parsed.mediaSha;
          if (!shaToDelete) {
            const mCheck = await fetch(
              `https://api.github.com/repos/${owner}/${repo}/contents/${parsed.mediaPath}?ref=${branch}`,
              { headers }
            );
            if (mCheck.ok) {
              const mInfo = await mCheck.json();
              shaToDelete = mInfo.sha;
            }
          }
          if (shaToDelete) {
            await fetch(`https://api.github.com/repos/${owner}/${repo}/contents/${parsed.mediaPath}`, {
              method: 'DELETE',
              headers,
              body: JSON.stringify({ message: `Delete media ${parsed.title}`, branch, sha: shaToDelete })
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

    // 8. TRIGGER COMPILE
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

    // 9. CHECK BUILD STATUS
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

    // 10. FETCH COMPILED .BIN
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