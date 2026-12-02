module.exports = async function handler(req, res) {
  res.setHeader("Content-Type", "application/json");

  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  try {
    const body = typeof req.body === "string" ? JSON.parse(req.body) : (req.body || {});
    const { passcode, action } = body;

    const GITHUB_TOKEN =
      process.env.GITHUB_TOKEN ||
      process.env.GH_TOKEN ||
      process.env.GITHUB_PAT;

    const EXPECTED_PASS =
      process.env.VAULT_PASSCODE ||
      process.env.PASSCODE ||
      process.env.APP_PASSCODE ||
      process.env.SECRET_PASSCODE ||
      process.env.VAULT_PASS;

    let owner = process.env.GITHUB_OWNER || "jyothishy94-bot";
    let repo = "My-store";
    if (process.env.GITHUB_REPO) {
      if (process.env.GITHUB_REPO.includes("/")) {
        const parts = process.env.GITHUB_REPO.split("/");
        owner = parts[0];
        repo = parts[1];
      } else {
        repo = process.env.GITHUB_REPO;
      }
    }
    const branch = process.env.GITHUB_BRANCH || "main";

    if (EXPECTED_PASS) {
      if (!passcode || passcode !== EXPECTED_PASS) {
        return res.status(401).json({ error: "Wrong passcode" });
      }
    } else if (!passcode) {
      return res.status(401).json({ error: "Wrong passcode" });
    }

    if (!GITHUB_TOKEN) {
      return res.status(500).json({ error: "Missing GITHUB_TOKEN on server" });
    }

    const ghHeaders = {
      Authorization: `Bearer ${GITHUB_TOKEN}`,
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      "User-Agent": "CodeVault-App",
      "Content-Type": "application/json"
    };

    // 1. LIST ALL DOCUMENTS FROM vault_docs/
    if (action === "list") {
      const listUrl = `https://api.github.com/repos/${owner}/${repo}/contents/vault_docs?ref=${branch}`;
      const listResp = await fetch(listUrl, { headers: ghHeaders });

      if (listResp.status === 404) {
        return res.status(200).json({ docs: [] });
      }
      if (!listResp.ok) {
        const errText = await listResp.text();
        return res.status(listResp.status).json({ error: `GitHub list error: ${errText}` });
      }

      const items = await listResp.json();
      if (!Array.isArray(items)) {
        return res.status(200).json({ docs: [] });
      }

      const jsonFiles = items.filter((f) => f.type === "file" && f.name.endsWith(".json"));
      const docs = await Promise.all(
        jsonFiles.map(async (file) => {
          try {
            const fileResp = await fetch(file.url, { headers: ghHeaders });
            if (!fileResp.ok) return null;
            const fileData = await fileResp.json();
            const raw = Buffer.from((fileData.content || "").replace(/\n/g, ""), "base64").toString("utf8");
            const parsed = JSON.parse(raw);
            return {
              id: parsed.id || file.name.replace(/\.json$/, ""),
              title: parsed.title || file.name,
              lang: parsed.lang || "text",
              code: parsed.code || "",
              updatedAt: parsed.updatedAt || 0
            };
          } catch {
            return null;
          }
        })
      );

      const cleanDocs = docs
        .filter(Boolean)
        .sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));

      return res.status(200).json({ docs: cleanDocs });
    }

    // 2. SAVE DOCUMENT TO vault_docs/<id>.json
    if (action === "save") {
      const { id, title, lang, code } = body;
      const docId = (id || `doc_${Date.now()}`).replace(/[^a-zA-Z0-9_-]/g, "_");
      const filePath = `vault_docs/${docId}.json`;
      const contentUrl = `https://api.github.com/repos/${owner}/${repo}/contents/${filePath}`;

      let existingSha = undefined;
      const checkResp = await fetch(`${contentUrl}?ref=${branch}`, { headers: ghHeaders });
      if (checkResp.ok) {
        const existingData = await checkResp.json();
        existingSha = existingData.sha;
      }

      const docPayload = {
        id: docId,
        title: title || "Untitled",
        lang: lang || "text",
        code: code || "",
        updatedAt: Date.now()
      };

      const encodedContent = Buffer.from(JSON.stringify(docPayload, null, 2), "utf8").toString("base64");

      const putBody = {
        message: `Save ${docPayload.title}`,
        content: encodedContent,
        branch
      };
      if (existingSha) putBody.sha = existingSha;

      const putResp = await fetch(contentUrl, {
        method: "PUT",
        headers: ghHeaders,
        body: JSON.stringify(putBody)
      });

      if (!putResp.ok) {
        const errText = await putResp.text();
        return res.status(putResp.status).json({ error: errText });
      }

      return res.status(200).json({ ok: true, id: docId });
    }

    // 3. DELETE DOCUMENT FROM vault_docs/
    if (action === "delete") {
      const { id } = body;
      if (!id) return res.status(400).json({ error: "Missing document id" });

      const cleanId = id.replace(/[^a-zA-Z0-9_-]/g, "_");
      const filePath = `vault_docs/${cleanId}.json`;
      const contentUrl = `https://api.github.com/repos/${owner}/${repo}/contents/${filePath}`;

      const checkResp = await fetch(`${contentUrl}?ref=${branch}`, { headers: ghHeaders });
      if (!checkResp.ok) {
        return res.status(404).json({ error: "Document not found on GitHub" });
      }
      const existingData = await checkResp.json();

      const delResp = await fetch(contentUrl, {
        method: "DELETE",
        headers: ghHeaders,
        body: JSON.stringify({
          message: `Delete ${cleanId}`,
          sha: existingData.sha,
          branch
        })
      });

      if (!delResp.ok) {
        const errText = await delResp.text();
        return res.status(delResp.status).json({ error: errText });
      }

      return res.status(200).json({ ok: true });
    }

    // 4. TRIGGER UNENCRYPTED C++ / ARDUINO COMPILATION ON GITHUB ACTIONS
    if (action === "compile") {
      const { title, code, board, libraries } = body;
      if (!code || !code.trim()) {
        return res.status(400).json({ error: "No C++ code provided to compile" });
      }
      if (code.startsWith("ENC_V1:")) {
        return res.status(400).json({ error: "Encrypted text cannot be compiled. Open raw C++ code first." });
      }

      const code_b64 = Buffer.from(code, "utf8").toString("base64");
      const safeFilename =
        (title || "firmware")
          .trim()
          .replace(/\.(ino|cpp|h)$/i, "")
          .replace(/[^a-zA-Z0-9._-]/g, "_") || "firmware";

      const dispatchUrl = `https://api.github.com/repos/${owner}/${repo}/actions/workflows/compile.yml/dispatches`;
      const dispatchResp = await fetch(dispatchUrl, {
        method: "POST",
        headers: ghHeaders,
        body: JSON.stringify({
          ref: branch,
          inputs: {
            code_b64,
            board: board || "esp32:esp32:esp32",
            libraries: libraries || "",
            filename: safeFilename
          }
        })
      });

      if (dispatchResp.status !== 204 && !dispatchResp.ok) {
        const errText = await dispatchResp.text();
        return res.status(dispatchResp.status).json({ error: `GitHub Actions error: ${errText}` });
      }

      return res.status(200).json({
        ok: true,
        actionsUrl: `https://github.com/${owner}/${repo}/actions`
      });
    }

    return res.status(400).json({ error: "Unknown action" });
  } catch (err) {
    return res.status(500).json({ error: err.message || "Internal server error" });
  }
};
