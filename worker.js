const DEFAULT_VIDEO_ID = "twa9j-hqCCE";
const DEFAULT_CHANNEL_ID = "UCIRuFXg9R--XwttUg4zfw_w";
const OAUTH_REDIRECT_URI =
  "https://top-chat.liyasmuhammedmvuae.workers.dev/oauth/callback";
const BLOCKED_USERS = new Set([
  "emlee.y",
  "streamelements",
  "nightbot",
  "streamlabs",
  "liyaasmv"
]);

// 1. മോഡറേറ്റർ സിങ്ക് സമയം 30 മിനിറ്റായി കൂട്ടി ക്വാട്ട ലാഭിക്കുന്നു
const MOD_SYNC_INTERVAL_MS = 600000; // 10 minutes

const topChatWorker = {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    try {
      if (url.pathname === "/health" && request.method === "GET") {
        const supabase = await getSupabaseGemsStats(env);
        return json({
          ok: true,
          worker: "top-chat",
          supabase: {
            configured: supabase.configured,
            connected: supabase.connected,
            syncedUsers: supabase.rows.length
          },
          updatedAt: new Date().toISOString()
        });
      }
      if (url.pathname === "/leaderboard" && request.method === "GET") {
        const supabase = await getSupabaseGemsStats(env);
        if (!supabase.connected) {
          return json({ ok: false, error: "supabase_unavailable" }, 503);
        }
        const limit = Math.min(100, Math.max(1, Number(url.searchParams.get("limit")) || 10));
        const users = [...supabase.rows]
          .sort((a, b) => Number(b.gems || 0) - Number(a.gems || 0))
          .slice(0, limit)
          .map(user => ({
            channelId: user.channel_id,
            username: String(user.username || "").replace(/^@+/, ""),
            gems: Number(user.gems || 0)
          }));
        return json({ ok: true, users, updatedAt: new Date().toISOString() });
      }
      /* =====================================================
         OAUTH START
      ===================================================== */
      if (
        url.pathname === "/oauth/start" &&
        request.method === "GET"
      ) {
        const key = url.searchParams.get("key") || "";
        if (!env.ADMIN_KEY || key !== env.ADMIN_KEY) {
          return new Response("unauthorized", {
            status: 401
          });
        }
        return await startYouTubeOAuth(env);
      }
      /* =====================================================
         OAUTH CALLBACK
      ===================================================== */
      if (
        url.pathname === "/oauth/callback" &&
        request.method === "GET"
      ) {
        return await handleYouTubeOAuthCallback(
          request,
          env
        );
      }
      /* =====================================================
         VIEWER YOUTUBE LOGIN (separate from channel-owner bot OAuth)
      ===================================================== */
      if (url.pathname === "/viewer/oauth/start" && request.method === "GET") {
        return await startViewerOAuth(request, env);
      }
      if (url.pathname === "/viewer/oauth/callback" && request.method === "GET") {
        return await handleViewerOAuthCallback(request, env);
      }
      if (url.pathname === "/api/me" && request.method === "GET") {
        const viewer = await getViewerSession(request, env);
        if (!viewer) return json({ authenticated: false }, 401);
        const dashboard = await getDashboard(env);
        const profile = (dashboard.users || []).find(user => user.channelId === viewer.channel_id) || null;
        return json({
          authenticated: true,
          viewer: { channelId: viewer.channel_id, username: viewer.username },
          profile
        });
      }
      if (url.pathname === "/api/login/code" && request.method === "POST") {
        const live = await env.DB.prepare("SELECT live_chat_id FROM stream_state WHERE id = 1").first();
        if (!live?.live_chat_id) return json({ok:false,error:"stream_offline"},409);
        await ensureViewerAuthTables(env); const state=base64Url(crypto.getRandomValues(new Uint8Array(32))); const hash=await hashViewerToken(state); const now=Date.now();
        await env.DB.prepare("DELETE FROM viewer_login_codes WHERE expires_at <= ? OR used_at IS NOT NULL").bind(now).run();
        let code=""; for(let i=0;i<8;i++){ const candidate=String(crypto.getRandomValues(new Uint32Array(1))[0]%1000000).padStart(6,"0"); try { await env.DB.prepare("INSERT INTO viewer_login_codes (code,browser_hash,created_at,expires_at) VALUES (?,?,?,?)").bind(candidate,hash,now,now+90000).run(); code=candidate; break; } catch(e){} }
        if(!code) return json({ok:false,error:"please_try_again"},503);
        return new Response(JSON.stringify({ok:true,code}),{headers:{"content-type":"application/json; charset=UTF-8","cache-control":"no-store","set-cookie":`topchat_login_state=${encodeURIComponent(state)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=120`}});
      }
      if (url.pathname === "/api/login/status" && request.method === "GET") {
        await ensureViewerAuthTables(env); const state=readCookie(request,"topchat_login_state"); if(!state) return json({ok:false,error:"login_expired"},401);
        const row=await env.DB.prepare("SELECT claimed_channel_id,claimed_username,expires_at,used_at FROM viewer_login_codes WHERE browser_hash=? ORDER BY created_at DESC LIMIT 1").bind(await hashViewerToken(state)).first();
        if(!row||Number(row.expires_at)<=Date.now()||row.used_at) return json({ok:false,error:"login_expired"},410); return json({ok:true,claimed:!!row.claimed_channel_id,username:row.claimed_username||null});
      }
      if (url.pathname === "/api/login/confirm" && request.method === "POST") {
        await ensureViewerAuthTables(env); const state=readCookie(request,"topchat_login_state"); if(!state) return json({ok:false,error:"login_expired"},401); const hash=await hashViewerToken(state); const now=Date.now();
        const row=await env.DB.prepare("SELECT code,claimed_channel_id,claimed_username,expires_at,used_at FROM viewer_login_codes WHERE browser_hash=? ORDER BY created_at DESC LIMIT 1").bind(hash).first();
        if(!row||!row.claimed_channel_id||Number(row.expires_at)<=now||row.used_at) return json({ok:false,error:"code_not_claimed_or_expired"},409);
        const used=await env.DB.prepare("UPDATE viewer_login_codes SET used_at=? WHERE code=? AND browser_hash=? AND used_at IS NULL AND expires_at>? AND claimed_channel_id IS NOT NULL").bind(now,row.code,hash,now).run(); if(Number(used.meta?.changes||0)!==1) return json({ok:false,error:"code_already_used"},409);
        const token=base64Url(crypto.getRandomValues(new Uint8Array(48))); const expires=now+VIEWER_SESSION_DAYS*86400000; await env.DB.prepare("DELETE FROM viewer_sessions WHERE expires_at<=?").bind(now).run(); await env.DB.prepare("INSERT INTO viewer_sessions (token_hash,channel_id,username,created_at,expires_at) VALUES (?,?,?,?,?)").bind(await hashViewerToken(token),row.claimed_channel_id,row.claimed_username,now,expires).run();
        return new Response(JSON.stringify({ok:true}),{headers:{"content-type":"application/json; charset=UTF-8","cache-control":"no-store","set-cookie":`${VIEWER_SESSION_COOKIE}=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${VIEWER_SESSION_DAYS*86400}`}});
      }
      if (url.pathname === "/api/shop" && request.method === "GET") {
        // Public read-only shop lookup. Username is resolved against the public
        // leaderboard to an immutable YouTube channel ID; no browser login/cookie.
        const requestedName = String(url.searchParams.get("username") || "").trim().replace(/^@+/, "").slice(0, 50);
        if (!requestedName) return json({ ok: false, error: "username_required" }, 400);
        const dashboard = await getDashboard(env);
        const matched = (dashboard.users || []).find(user =>
          String(user.username || "").trim().replace(/^@+/, "").toLowerCase() === requestedName.toLowerCase()
        );
        if (!matched || !matched.channelId) return json({ ok: false, error: "viewer_not_found" }, 404);
        const result = await callEmleeShopApi(env, {
          action: "shop_public_info", username: matched.username, channelId: matched.channelId
        });
        return json(result, result.ok ? 200 : 502, { "cache-control": "no-store" });
      }
      if (url.pathname === "/api/logout" && request.method === "POST") {
        await revokeViewerSession(request, env);
        return new Response(JSON.stringify({ ok: true }), {
          headers: {
            "content-type": "application/json; charset=UTF-8",
            "cache-control": "no-store",
            "set-cookie": "topchat_viewer_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0"
          }
        });
      }
      /* =====================================================
         DASHBOARD JAVASCRIPT
      ===================================================== */
      if (url.pathname === "/shop.js" && request.method === "GET") {
        return new Response(SHOP_JS, {
          headers: {
            "content-type": "application/javascript; charset=UTF-8",
            "cache-control": "no-store",
            "x-content-type-options": "nosniff"
          }
        });
      }
      if (url.pathname === "/dashboard.js" && request.method === "GET") {
        return new Response(DASHBOARD_JS, {
          headers: {
            "content-type": "application/javascript; charset=UTF-8",
            "cache-control": "no-store",
            "x-content-type-options": "nosniff"
          }
        });
      }
      /* =====================================================
         DASHBOARD
      ===================================================== */
      if (
        url.pathname === "/" ||
        url.pathname === "/index.html"
      ) {
        const page = DASHBOARD_HTML.replace(
          '<script src="/dashboard.js" defer></script>',
          '<script>\n' + DASHBOARD_JS + '\n</script>'
        );
        return new Response(page, {
          headers: {
            "content-type": "text/html; charset=UTF-8",
            "cache-control": "no-store",
            "x-content-type-options": "nosniff"
          }
        });
      }
      /* =====================================================
         PUBLIC DATA
      ===================================================== */
      if (url.pathname === "/api/data") {
        // A page request is the collection trigger; no Cron Trigger is required.
        // The cooldown inside maybeCollectChat limits YouTube API usage.
        if (ctx && typeof ctx.waitUntil === "function") {
          ctx.waitUntil(
            maybeCollectChat(env).catch(error =>
              console.error("Background chat collection failed", error)
            )
          );
        } else {
          await maybeCollectChat(env);
        }
        return json(await getDashboard(env));
      }
      /* =====================================================
         LIVE MESSAGE MODERATION BRIDGE (Apps Script -> Worker)
      ===================================================== */
      if (url.pathname === "/api/moderate" && request.method === "POST") {
        const body = await request.json().catch(() => ({}));
        if (!env.EMLEE_API_TOKEN || String(body.token || "") !== String(env.EMLEE_API_TOKEN)) {
          return json({ ok: false, error: "unauthorized" }, 401);
        }
        const liveChatId = String(body.liveChatId || "").trim();
        const messageId = String(body.messageId || "").trim();
        const channelId = String(body.channelId || "").trim();
        const username = String(body.username || "Viewer").trim().replace(/^@+/, "");
        const text = String(body.text || "").trim();
        if (!liveChatId || !messageId || !channelId || !text) {
          return json({ ok: false, error: "liveChatId, messageId, channelId and text are required" }, 400);
        }
        const moderated = await applyBadWordModeration(
          env, liveChatId, { id: messageId }, channelId, username,
          String(body.profileImageUrl || ""), text
        );
        return json({
          ok: true,
          moderated: !!moderated,
          strike: Number(moderated?.strike || 0),
          tier: Number(moderated?.tier || 0),
          timeoutApplied: !!moderated?.timeoutApplied
        });
      }
      /* =====================================================
         VIEWER SEARCH / PROFILE
      ===================================================== */
      if (url.pathname === "/api/search" && request.method === "GET") {
        const q = String(url.searchParams.get("q") || "").trim().toLowerCase();
        if (!q) return json({ users: [] });
        const data = await getDashboard(env);
        return json({ users: (data.users || []).filter(user =>
          String(user.username || "").toLowerCase().includes(q)
        ).slice(0, 20) });
      }
      if (url.pathname === "/api/profile" && request.method === "GET") {
        const q = String(url.searchParams.get("username") || "").trim().toLowerCase();
        const data = await getDashboard(env);
        const user = (data.users || []).find(item =>
          String(item.username || "").toLowerCase() === q
        );
        return user ? json({ user }) : json({ error: "viewer not found" }, 404);
      }
      /* =====================================================
         VIEWER PROFILE LIKES & COMMENTS
      ===================================================== */
      if (url.pathname === "/api/profile/interactions" && request.method === "GET") {
        const profileChannelId = String(url.searchParams.get("channelId") || "").trim();
        if (!profileChannelId) return json({ error: "channelId is required" }, 400);
        await ensureProfileInteractionTables(env);
        const viewer = await getViewerSession(request, env);
        const [countRow, comments, likedRow] = await Promise.all([
          env.DB.prepare("SELECT COUNT(*) AS total FROM profile_likes WHERE profile_channel_id = ?").bind(profileChannelId).first(),
          env.DB.prepare("SELECT id, viewer_channel_id, viewer_username, comment_text, created_at FROM profile_comments WHERE profile_channel_id = ? ORDER BY id DESC LIMIT 50").bind(profileChannelId).all(),
          viewer ? env.DB.prepare("SELECT 1 AS liked FROM profile_likes WHERE profile_channel_id = ? AND viewer_channel_id = ?").bind(profileChannelId, viewer.channel_id).first() : Promise.resolve(null)
        ]);
        return json({ likeCount: Number(countRow?.total || 0), liked: !!likedRow, authenticated: !!viewer, viewerChannelId: viewer?.channel_id || null, comments: comments.results || [] });
      }
      if (url.pathname === "/api/profile/like" && request.method === "POST") {
        const viewer = await getViewerSession(request, env);
        if (!viewer) return json({ error: "sign in with YouTube to like a profile" }, 401);
        const body = await request.json().catch(() => ({}));
        const profileChannelId = String(body.channelId || "").trim();
        if (!profileChannelId || profileChannelId === viewer.channel_id) return json({ error: "you cannot like your own profile" }, 400);
        await ensureProfileInteractionTables(env);
        if (body.liked === true) {
          await env.DB.prepare("INSERT OR IGNORE INTO profile_likes (profile_channel_id, viewer_channel_id, created_at) VALUES (?, ?, ?)").bind(profileChannelId, viewer.channel_id, Date.now()).run();
        } else {
          await env.DB.prepare("DELETE FROM profile_likes WHERE profile_channel_id = ? AND viewer_channel_id = ?").bind(profileChannelId, viewer.channel_id).run();
        }
        const count = await env.DB.prepare("SELECT COUNT(*) AS total FROM profile_likes WHERE profile_channel_id = ?").bind(profileChannelId).first();
        return json({ ok: true, liked: body.liked === true, likeCount: Number(count?.total || 0) });
      }
      if (url.pathname === "/api/profile/comments" && request.method === "POST") {
        const viewer = await getViewerSession(request, env);
        if (!viewer) return json({ error: "sign in with YouTube to comment" }, 401);
        const body = await request.json().catch(() => ({}));
        const profileChannelId = String(body.channelId || "").trim();
        const commentText = String(body.comment || "").trim();
        if (!profileChannelId || profileChannelId === viewer.channel_id) return json({ error: "you cannot comment on your own profile" }, 400);
        if (!commentText || commentText.length > 400) return json({ error: "comment must be between 1 and 400 characters" }, 400);
        await ensureProfileInteractionTables(env);
        const result = await env.DB.prepare("INSERT INTO profile_comments (profile_channel_id, viewer_channel_id, viewer_username, comment_text, created_at) VALUES (?, ?, ?, ?, ?)").bind(profileChannelId, viewer.channel_id, viewer.username, commentText, Date.now()).run();
        return json({ ok: true, id: result.meta?.last_row_id || null });
      }
      const deleteCommentMatch = url.pathname.match(/^\/api\/profile\/comments\/(\d+)$/);
      if (deleteCommentMatch && request.method === "DELETE") {
        const viewer = await getViewerSession(request, env);
        if (!viewer) return json({ error: "sign in with YouTube to delete your comment" }, 401);
        await ensureProfileInteractionTables(env);
        const result = await env.DB.prepare("DELETE FROM profile_comments WHERE id = ? AND viewer_channel_id = ?").bind(Number(deleteCommentMatch[1]), viewer.channel_id).run();
        return json({ ok: true, deleted: Number(result.meta?.changes || 0) > 0 });
      }
      /* =====================================================
         ADMIN MANUAL MODERATOR CONTROL
      ===================================================== */
      if (url.pathname === "/api/moderators/manual" && request.method === "POST") {
        const body = await request.json().catch(() => ({}));
        if (!env.ADMIN_KEY || String(body.key || "") !== String(env.ADMIN_KEY)) {
          return json({ ok: false, error: "unauthorized" }, 401);
        }
        const action = String(body.action || "").toLowerCase();
        const channelId = String(body.channelId || "").trim();
        const username = String(body.username || "").trim().replace(/^@+/, "");
        const givenBy = String(body.givenBy || "admin").trim().slice(0, 80);
        if (!["mod", "unmod"].includes(action) || !channelId || !username) {
          return json({ ok: false, error: "action, channelId and username are required" }, 400);
        }
        if (isBlockedUser(username)) {
          return json({ ok: false, error: "blocked users cannot be moderators" }, 400);
        }
        await ensureModOverrideIdentityColumn(env);
        const giver = givenBy && givenBy.toLowerCase() !== "admin"
          ? await env.DB.prepare(`
              SELECT channel_id
              FROM chat_users
              WHERE LOWER(LTRIM(TRIM(username), '@')) = LOWER(LTRIM(?, '@'))
                 OR channel_id = ?
              LIMIT 1
            `).bind(givenBy, givenBy).first()
          : null;
        const givenByChannelId = giver?.channel_id || null;
        const state = await env.DB.prepare(
          "SELECT live_chat_id FROM stream_state WHERE id = 1"
        ).first();
        if (!state?.live_chat_id) {
          return json({ ok: false, error: "no active live chat is available" }, 409);
        }
        await env.DB.prepare(`
          INSERT OR REPLACE INTO mod_overrides
            (channel_id, username, mode, given_by, given_by_channel_id, updated_at)
          VALUES (?, ?, ?, ?, ?, datetime('now'))
        `).bind(channelId, username, action === "mod" ? "force_add" : "force_remove", givenBy, givenByChannelId).run();

        await syncModerators(env, state.live_chat_id);
        const actual = await env.DB.prepare(`
          SELECT channel_id, username, youtube_moderator_id
          FROM live_moderators WHERE channel_id = ? AND live_chat_id = ?
        `).bind(channelId, state.live_chat_id).first();
        const success = action === "mod" ? !!actual : !actual;
        return json({
          ok: success,
          action,
          username,
          moderator: !!actual,
          message: success ? "moderator status updated" : "youtube did not confirm the requested change"
        }, success ? 200 : 502);
      }
      /* =====================================================
         PUBLIC MODERATOR DATA
      ===================================================== */
      if (
        url.pathname === "/api/moderators" &&
        request.method === "GET"
      ) {
        return json(
          await getModerators(env)
        );
      }
      return json(
        { error: "not found" },
        404
      );
    } catch (error) {
      console.error(error);
      return json({
        error:
          error?.message ||
          "server error"
      }, 500);
    }
  }
};

/* =========================================================
   VIEWER AUTH HELPERS
   Viewer identity OAuth is deliberately separate from owner bot OAuth.
========================================================= */
const VIEWER_SESSION_DAYS = 90;
const VIEWER_SESSION_COOKIE = "topchat_viewer_session";
async function ensureViewerAuthTables(env) {
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS viewer_oauth_states (
    state TEXT PRIMARY KEY,
    code_verifier TEXT NOT NULL,
    created_at INTEGER NOT NULL
  )`).run();
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS viewer_sessions (
    token_hash TEXT PRIMARY KEY,
    channel_id TEXT NOT NULL,
    username TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
  )`).run();
  await env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_viewer_sessions_expiry ON viewer_sessions(expires_at)`).run();
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS viewer_login_codes (code TEXT PRIMARY KEY, browser_hash TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, claimed_channel_id TEXT, claimed_username TEXT, used_at INTEGER)`).run();
  await env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_viewer_login_browser ON viewer_login_codes(browser_hash, created_at DESC)`).run();
}
function base64Url(bytes) {
  let binary = "";
  for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
async function sha256Text(value) {
  return await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
}
async function hashViewerToken(value) {
  return base64Url(await sha256Text(value));
}
function readCookie(request, name) {
  const cookie = request.headers.get("Cookie") || "";
  for (const part of cookie.split(";")) {
    const index = part.indexOf("=");
    if (index < 0) continue;
    if (part.slice(0, index).trim() === name) return decodeURIComponent(part.slice(index + 1).trim());
  }
  return "";
}
async function startViewerOAuth(request, env) {
  if (!env.YOUTUBE_OAUTH_CLIENT_ID || !env.YOUTUBE_OAUTH_CLIENT_SECRET) {
    return new Response("Viewer login is not configured: add the existing Google OAuth client ID and secret as Worker secrets.", { status: 503 });
  }
  await ensureViewerAuthTables(env);
  const state = base64Url(crypto.getRandomValues(new Uint8Array(32)));
  const verifier = base64Url(crypto.getRandomValues(new Uint8Array(48)));
  const challenge = base64Url(await sha256Text(verifier));
  await env.DB.prepare("DELETE FROM viewer_oauth_states WHERE created_at < ?").bind(Date.now() - 10 * 60 * 1000).run();
  await env.DB.prepare("INSERT INTO viewer_oauth_states (state, code_verifier, created_at) VALUES (?, ?, ?)").bind(state, verifier, Date.now()).run();
  const redirectUri = new URL("/viewer/oauth/callback", request.url).toString();
  const params = new URLSearchParams({
    client_id: env.YOUTUBE_OAUTH_CLIENT_ID,
    redirect_uri: redirectUri,
    response_type: "code",
    scope: "openid https://www.googleapis.com/auth/youtube.readonly",
    include_granted_scopes: "true",
    state,
    code_challenge: challenge,
    code_challenge_method: "S256",
    prompt: "select_account"
  });
  return Response.redirect("https://accounts.google.com/o/oauth2/v2/auth?" + params.toString(), 302);
}
async function handleViewerOAuthCallback(request, env) {
  await ensureViewerAuthTables(env);
  const url = new URL(request.url);
  const oauthError = url.searchParams.get("error");
  if (oauthError) return new Response("YouTube login was cancelled: " + escapeHtml(oauthError), { status: 400, headers: { "content-type": "text/plain; charset=UTF-8" } });
  const code = url.searchParams.get("code") || "";
  const state = url.searchParams.get("state") || "";
  if (!code || !state) return new Response("Missing Google OAuth code or state.", { status: 400 });
  const saved = await env.DB.prepare("SELECT code_verifier, created_at FROM viewer_oauth_states WHERE state = ?").bind(state).first();
  await env.DB.prepare("DELETE FROM viewer_oauth_states WHERE state = ?").bind(state).run();
  if (!saved || Date.now() - Number(saved.created_at) > 10 * 60 * 1000) return new Response("Login session expired. Please try again.", { status: 400 });
  const redirectUri = new URL("/viewer/oauth/callback", request.url).toString();
  const tokenResponse = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      code,
      client_id: env.YOUTUBE_OAUTH_CLIENT_ID,
      client_secret: env.YOUTUBE_OAUTH_CLIENT_SECRET,
      redirect_uri: redirectUri,
      grant_type: "authorization_code",
      code_verifier: saved.code_verifier
    })
  });
  const tokenData = await tokenResponse.json().catch(() => ({}));
  if (!tokenResponse.ok || !tokenData.access_token) {
    console.error("Viewer OAuth token exchange failed", tokenResponse.status, tokenData.error || "unknown error");
    return new Response("YouTube login failed. Please try again.", { status: 502 });
  }
  const channelResponse = await fetch("https://www.googleapis.com/youtube/v3/channels?part=id,snippet&mine=true", {
    headers: { Authorization: `Bearer ${tokenData.access_token}` }
  });
  const channelData = await channelResponse.json().catch(() => ({}));
  const channel = channelData?.items?.[0];
  if (!channel?.id) {
    return new Response("This Google account does not have an accessible YouTube channel. Create or select a YouTube channel and try again.", { status: 403 });
  }
  const username = String(channel.snippet?.title || channel.snippet?.customUrl || "YouTube viewer").trim().slice(0, 100);
  const rawSession = base64Url(crypto.getRandomValues(new Uint8Array(48)));
  const now = Date.now();
  const expiresAt = now + VIEWER_SESSION_DAYS * 24 * 60 * 60 * 1000;
  await env.DB.prepare("DELETE FROM viewer_sessions WHERE expires_at <= ?").bind(now).run();
  await env.DB.prepare("INSERT INTO viewer_sessions (token_hash, channel_id, username, created_at, expires_at) VALUES (?, ?, ?, ?, ?)")
    .bind(await hashViewerToken(rawSession), channel.id, username, now, expiresAt).run();
  return new Response(null, {
    status: 302,
    headers: {
      "location": new URL("/", request.url).toString(),
      "cache-control": "no-store",
      "set-cookie": `${VIEWER_SESSION_COOKIE}=${encodeURIComponent(rawSession)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${VIEWER_SESSION_DAYS * 24 * 60 * 60}`
    }
  });
}
async function ensureProfileInteractionTables(env) {
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS profile_likes (
    profile_channel_id TEXT NOT NULL,
    viewer_channel_id TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (profile_channel_id, viewer_channel_id)
  )`).run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_profile_likes_profile ON profile_likes(profile_channel_id)").run();
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS profile_comments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    profile_channel_id TEXT NOT NULL,
    viewer_channel_id TEXT NOT NULL,
    viewer_username TEXT NOT NULL,
    comment_text TEXT NOT NULL,
    created_at INTEGER NOT NULL
  )`).run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_profile_comments_profile ON profile_comments(profile_channel_id, id DESC)").run();
}
async function getViewerSession(request, env) {
  const raw = readCookie(request, VIEWER_SESSION_COOKIE);
  if (!raw) return null;
  await ensureViewerAuthTables(env);
  const row = await env.DB.prepare(`SELECT channel_id, username, expires_at FROM viewer_sessions WHERE token_hash = ?`).bind(await hashViewerToken(raw)).first();
  if (!row || Number(row.expires_at) <= Date.now()) {
    if (row) await env.DB.prepare("DELETE FROM viewer_sessions WHERE token_hash = ?").bind(await hashViewerToken(raw)).run();
    return null;
  }
  return row;
}
async function revokeViewerSession(request, env) {
  const raw = readCookie(request, VIEWER_SESSION_COOKIE);
  if (!raw) return;
  await ensureViewerAuthTables(env);
  await env.DB.prepare("DELETE FROM viewer_sessions WHERE token_hash = ?").bind(await hashViewerToken(raw)).run();
}

/* =========================================================
   BASIC HELPERS
========================================================= */
function json(data, status = 200) {
  return new Response(
    JSON.stringify(data),
    {
      status,
      headers: {
        "content-type":
          "application/json; charset=UTF-8",
        "cache-control": "no-store"
      }
    }
  );
}
function normalizeUsername(username) {
  return String(username || "")
    .trim()
    .toLowerCase();
}
function isBlockedUser(username) {
  return BLOCKED_USERS.has(
    normalizeUsername(username)
  );
}
function getVideoId(env) {
  return (
    env.YOUTUBE_VIDEO_ID ||
    DEFAULT_VIDEO_ID
  );
}
function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}
/* =========================================================
   OAUTH
========================================================= */
async function startYouTubeOAuth(env) {
  const state =
    crypto.randomUUID();
  await env.DB
    .prepare(`
      INSERT OR REPLACE INTO oauth_state
      (
        id,
        state,
        created_at
      )
      VALUES (
        1,
        ?,
        ?
      )
    `)
    .bind(
      state,
      Date.now()
    )
    .run();
  const params =
    new URLSearchParams({
      client_id:
        env.YOUTUBE_OAUTH_CLIENT_ID,
      redirect_uri:
        OAUTH_REDIRECT_URI,
      response_type:
        "code",
      scope:
        "https://www.googleapis.com/auth/youtube.force-ssl",
      access_type:
        "offline",
      prompt:
        "consent",
      state
    });
  return Response.redirect(
    "https://accounts.google.com/o/oauth2/v2/auth?" +
      params.toString(),
    302
  );
}
async function handleYouTubeOAuthCallback(
  request,
  env
) {
  const url =
    new URL(request.url);
  const code =
    url.searchParams.get("code");
  const state =
    url.searchParams.get("state");
  const oauthError =
    url.searchParams.get("error");
  if (oauthError) {
    return new Response(
      `
      <html>
      <body style="
        background:#08090d;
        color:white;
        font-family:Arial;
        padding:40px;
      ">
      <h2>oauth cancelled</h2>
      <p>${escapeHtml(oauthError)}</p>
      </body>
      </html>
      `,
      {
        headers: {
          "content-type":
            "text/html; charset=UTF-8"
        }
      }
    );
  }
  if (!code || !state) {
    return new Response(
      "missing oauth code or state",
      {
        status: 400
      }
    );
  }
  const savedState =
    await env.DB
      .prepare(`
        SELECT
          state,
          created_at
        FROM oauth_state
        WHERE id = 1
      `)
      .first();
  if (
    !savedState ||
    savedState.state !== state
  ) {
    return new Response(
      "invalid oauth state",
      {
        status: 400
      }
    );
  }
  await env.DB
    .prepare(`
      DELETE FROM oauth_state
      WHERE id = 1
    `)
    .run();
  const body =
    new URLSearchParams({
      code,
      client_id:
        env.YOUTUBE_OAUTH_CLIENT_ID,
      client_secret:
        env.YOUTUBE_OAUTH_CLIENT_SECRET,
      redirect_uri:
        OAUTH_REDIRECT_URI,
      grant_type:
        "authorization_code"
    });
  const tokenResponse =
    await fetch(
      "https://oauth2.googleapis.com/token",
      {
        method: "POST",
        headers: {
          "content-type":
            "application/x-www-form-urlencoded"
        },
        body
      }
    );
  const tokenData =
    await tokenResponse.json();
  if (
    !tokenResponse.ok ||
    !tokenData.refresh_token
  ) {
    return new Response(
      `
      <h2>oauth failed</h2>
      <pre>${escapeHtml(
        JSON.stringify(
          tokenData,
          null,
          2
        )
      )}</pre>
      `,
      {
        status: 400,
        headers: {
          "content-type":
            "text/html; charset=UTF-8"
        }
      }
    );
  }
  const accessToken =
    tokenData.access_token || "";
  /* ---------------------------------------------------------
     VERIFY CORRECT YOUTUBE CHANNEL
  --------------------------------------------------------- */
  const channelResponse =
    await fetch(
      "https://www.googleapis.com/youtube/v3/channels" +
        "?part=id&mine=true",
      {
        headers: {
          Authorization:
            `Bearer ${accessToken}`
        }
      }
    );
  const channelData =
    await channelResponse.json();
  const connectedChannelId =
    channelData?.items?.[0]?.id ||
    "";
  if (
    connectedChannelId !==
    DEFAULT_CHANNEL_ID
  ) {
    return new Response(
      `
      <html>
      <body style="
        background:#08090d;
        color:white;
        font-family:Arial;
        padding:40px;
      ">
      <h2>wrong youtube account</h2>
      <p>
        connect the youtube account that owns
        the target channel.
      </p>
      <p>
        connected channel:
        ${escapeHtml(
          connectedChannelId ||
          "unknown"
        )}
      </p>
      </body>
      </html>
      `,
      {
        status: 403,
        headers: {
          "content-type":
            "text/html; charset=UTF-8"
        }
      }
    );
  }
  const expiresAt =
    Date.now() +
    Number(
      tokenData.expires_in || 3600
    ) *
      1000;
  await env.DB
    .prepare(`
      INSERT OR REPLACE INTO oauth_tokens
      (
        id,
        access_token,
        refresh_token,
        expires_at,
        updated_at
      )
      VALUES (
        1,
        ?,
        ?,
        ?,
        datetime('now')
      )
    `)
    .bind(
      accessToken,
      tokenData.refresh_token,
      expiresAt
    )
    .run();
  return new Response(
    `
    <!doctype html>
    <html>
    <head>
      <meta
        name="viewport"
        content="width=device-width"
      >
      <title>
        youtube connected
      </title>
    </head>
    <body style="
      background:#08090d;
      color:white;
      font-family:Arial,sans-serif;
      display:flex;
      align-items:center;
      justify-content:center;
      min-height:100vh;
      text-align:center;
    ">
      <div>
        <h2>
          youtube connected
        </h2>
        <p>
          oauth setup successful.
        </p>
        <p>
          automatic moderator system is ready.
        </p>
      </div>
    </body>
    </html>
    `,
    {
      headers: {
        "content-type":
          "text/html; charset=UTF-8"
      }
    }
  );
}
async function getYouTubeAccessToken(env, forceRefresh = false) {
  const row =
    await env.DB
      .prepare(`
        SELECT
          access_token,
          refresh_token,
          expires_at
        FROM oauth_tokens
        WHERE id = 1
      `)
      .first();
  if (!row?.refresh_token) {
    return null;
  }
  if (
    !forceRefresh &&
    row.access_token &&
    row.expires_at &&
    Date.now() <
      Number(row.expires_at) -
        60000
  ) {
    return row.access_token;
  }
  const body =
    new URLSearchParams({
      client_id:
        env.YOUTUBE_OAUTH_CLIENT_ID,
      client_secret:
        env.YOUTUBE_OAUTH_CLIENT_SECRET,
      refresh_token:
        row.refresh_token,
      grant_type:
        "refresh_token"
    });
  const response =
    await fetch(
      "https://oauth2.googleapis.com/token",
      {
        method: "POST",
        headers: {
          "content-type":
            "application/x-www-form-urlencoded"
        },
        body
      }
    );
  const responseText = await response.text();
  if (!response.ok) {
    console.error("OAuth refresh failed:", response.status, responseText);
  }
  const data = JSON.parse(responseText);
  if (
    !response.ok ||
    !data.access_token
  ) {
    throw new Error(
      "youtube oauth refresh failed"
    );
  }
  const expiresAt =
    Date.now() +
    Number(
      data.expires_in || 3600
    ) *
      1000;
  await env.DB
    .prepare(`
      UPDATE oauth_tokens
      SET
        access_token = ?,
        expires_at = ?,
        updated_at = datetime('now')
      WHERE id = 1
    `)
    .bind(
      data.access_token,
      expiresAt
    )
    .run();
  return data.access_token;
}
/* =========================================================
   CHAT COLLECTION
========================================================= */
async function maybeCollectChat(env) {
  const nowIso = new Date().toISOString();
  // Atomic D1 compare-and-set prevents simultaneous page requests from
  // starting duplicate YouTube collection cycles.
  const lock = await env.DB.prepare(`
    UPDATE stream_state
    SET updated_at = ?
    WHERE id = 1
      AND (
        updated_at IS NULL
        OR julianday('now') - julianday(updated_at) >= (30.0 / 86400.0)
      )
  `).bind(nowIso).run();

  if (!Number(lock?.meta?.changes || 0)) return;
  try {
    await collectChat(env);
  } catch (error) {
    // Release the temporary lock on failure so the next page request can retry.
    await env.DB.prepare(`
      UPDATE stream_state SET updated_at = NULL
      WHERE id = 1 AND updated_at = ?
    `).bind(nowIso).run().catch(() => {});
    throw error;
  }
}
/* =========================================================
   BAD-WORD MODERATION
   1st: 1m timeout + 50 points
   2nd: 5m timeout + 100 points
   3rd+: 30m timeout + 400 points
========================================================= */
function normalizeModerationText(value) {
  return String(value || "")
    .toLowerCase()
    .normalize("NFKC")
    .replace(/[\u200B-\u200D\uFEFF]/g, "")
    .replace(/[^a-z0-9\s]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}