const DEFAULT_VIDEO_ID = "twa9j-hqCCE";
const DEFAULT_CHANNEL_ID = "UCIRuFXg9R--XwttUg4zfw_w";
const OAUTH_REDIRECT_URI =
  "https://top-chat.liyasmuhammedmvuae.workers.dev/oauth/callback";
const BLOCKED_USERS = new Set([
  "emlee.y",
  "emlieey",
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
        let code=""; for(let i=0;i<8;i++){ const candidate=String(crypto.getRandomValues(new Uint32Array(1))[0]%10000).padStart(4,"0"); try { await env.DB.prepare("INSERT INTO viewer_login_codes (code,browser_hash,created_at,expires_at) VALUES (?,?,?,?)").bind(candidate,hash,now,now+60000).run(); code=candidate; break; } catch(e){} }
        if(!code) return json({ok:false,error:"please_try_again"},503);
        return new Response(JSON.stringify({ok:true,code}),{headers:{"content-type":"application/json; charset=UTF-8","cache-control":"no-store","set-cookie":`topchat_login_state=${encodeURIComponent(state)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=90`}});
      }
      if (url.pathname === "/api/login/status" && request.method === "GET") {
        await ensureViewerAuthTables(env); const state=readCookie(request,"topchat_login_state"); if(!state) return json({ok:false,error:"login_expired"},401);
        const row=await env.DB.prepare("SELECT claimed_channel_id,claimed_username,expires_at,used_at FROM viewer_login_codes WHERE browser_hash=? ORDER BY created_at DESC LIMIT 1").bind(await hashViewerToken(state)).first();
        if(!row||Number(row.expires_at)<=Date.now()||row.used_at) return json({ok:false,error:"login_expired"},410); return json({ok:true,claimed:!!row.claimed_channel_id,username:row.claimed_username||null});
      }
      if (url.pathname === "/api/login/fail" && request.method === "POST") {
        await ensureViewerAuthTables(env);
        const state = readCookie(request, "topchat_login_state");
        if (!state) return json({ ok: false, skipped: true }, 401);
        const hash = await hashViewerToken(state);
        await env.DB.prepare("CREATE TABLE IF NOT EXISTS viewer_login_announcements (browser_hash TEXT PRIMARY KEY, outcome TEXT NOT NULL, created_at INTEGER NOT NULL)").run();
        const row = await env.DB.prepare("SELECT claimed_username FROM viewer_login_codes WHERE browser_hash=? ORDER BY created_at DESC LIMIT 1").bind(hash).first();
        const reserved = await env.DB.prepare("INSERT OR IGNORE INTO viewer_login_announcements (browser_hash, outcome, created_at) VALUES (?, 'failed', ?)").bind(hash, Date.now()).run();
        if (Number(reserved.meta?.changes || 0) !== 1) return json({ ok: true, duplicate: true });
        const loginName = String(row?.claimed_username || "").trim().replace(/^@+/, "").slice(0, 50);
        const message = loginName ? "@" + loginName + " login failed! try again 🔄" : "Top Chat login failed! try again 🔄";
        const announcement = await callEmleeShopApi(env, { action: "announce", message });
        if (!announcement.ok) console.error("Top Chat login failure announcement was not confirmed", announcement);
        return json({ ok: !!announcement.ok });
      }
      if (url.pathname === "/api/login/confirm" && request.method === "POST") {
        await ensureViewerAuthTables(env); const state=readCookie(request,"topchat_login_state"); if(!state) return json({ok:false,error:"login_expired"},401); const hash=await hashViewerToken(state); const now=Date.now();
        const row=await env.DB.prepare("SELECT code,claimed_channel_id,claimed_username,expires_at,used_at FROM viewer_login_codes WHERE browser_hash=? ORDER BY created_at DESC LIMIT 1").bind(hash).first();
        if(!row||!row.claimed_channel_id||Number(row.expires_at)<=now||row.used_at) return json({ok:false,error:"code_not_claimed_or_expired"},409);
        const used=await env.DB.prepare("UPDATE viewer_login_codes SET used_at=? WHERE code=? AND browser_hash=? AND used_at IS NULL AND expires_at>? AND claimed_channel_id IS NOT NULL").bind(now,row.code,hash,now).run(); if(Number(used.meta?.changes||0)!==1) return json({ok:false,error:"code_already_used"},409);
        const token=base64Url(crypto.getRandomValues(new Uint8Array(48))); const expires=now+VIEWER_SESSION_DAYS*86400000; await env.DB.prepare("DELETE FROM viewer_sessions WHERE expires_at<=?").bind(now).run(); await env.DB.prepare("INSERT INTO viewer_sessions (token_hash,channel_id,username,created_at,expires_at) VALUES (?,?,?,?,?)").bind(await hashViewerToken(token),row.claimed_channel_id,row.claimed_username,now,expires).run();
        // Announce only after the login code is consumed and the session is saved.
        // The atomic used_at update above guarantees one announcement per login.
        const loginName = String(row.claimed_username || "viewer").trim().replace(/^@+/, "").slice(0, 50);
        try {
          const announcement = await callEmleeShopApi(env, {
            action: "announce",
            message: "@" + loginName + " logged into Top Chat! ✅"
          });
          if (!announcement.ok) console.error("Top Chat login announcement was not confirmed", announcement);
        } catch (error) {
          console.error("Top Chat login announcement failed", error);
        }
        return new Response(JSON.stringify({ok:true}),{headers:{"content-type":"application/json; charset=UTF-8","cache-control":"no-store","set-cookie":`${VIEWER_SESSION_COOKIE}=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${VIEWER_SESSION_DAYS*86400}`}});
      }
      if (url.pathname === "/api/shop" && request.method === "GET") {
        // Gem Shop is scoped to the signed-in YouTube channel, never a typed username.
        const viewer = await getViewerSession(request, env);
        if (!viewer) return json({ ok: false, error: "sign_in_required" }, 401, { "cache-control": "no-store" });
        if (!viewer.channel_id || !viewer.username) return json({ ok: false, error: "viewer_profile_unavailable" }, 404, { "cache-control": "no-store" });
        const result = await callEmleeShopApi(env, {
          action: "shop_public_info", username: viewer.username, channelId: viewer.channel_id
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
function isBadWordAbuseMessage(value) {
  const normalized = normalizeModerationText(value);
  if (!normalized) return false;
  const words = normalized.split(" ").filter(Boolean);
  const candidates = [...words];
  // Catch spaced-out evasions such as "m y r" and "f u c k".
  for (let i = 0; i < words.length; i++) {
    for (let size = 2; size <= 8 && i + size <= words.length; size++) {
      candidates.push(words.slice(i, i + size).join(""));
    }
  }
  // Explicit abuse words requested for moderation.
  const directAbuseWords = new Set([
    "badword", "panni", "thayoli", "fuck", "fucking", "fucked",
    "andi", "myrle", "oombi", "oombiya", "oombiy", "mula",
    "pari", "pri", "parii", "prii"
  ]);
  if (candidates.some(word => directAbuseWords.has(word))) return true;

  const hasMyerFamily = candidates.some(word => /^m[ae]?y+r+h?[aeiou]*$/.test(word));
  const hasMyrleVariant = candidates.some(word => /^m[ae]?y+r+h?l+e*$/.test(word));
  const hasOombiVariant = candidates.some(word => /^o+m+b+i+[a-z]*$/.test(word));
  const hasKunnaFamily = candidates.some(word => /^k+u+n+n+[aeiouh]*$/.test(word));
  const hasPoorFamily = candidates.some(word => /^p+o+r{1,3}(?:a|an|en|ee)$/.test(word));
  const hasPoori = candidates.includes("poori");
  const familyOrSexualContext = /\b(umma|ummane|ummaye|ummene|ammaye|ammayude|thandha|thanda|ninne|ninte|kunich|kond|kadi|kadifull|panni|indakki|indaki|vidd|mattipikan|dpil)\b/.test(normalized);
  const familyTargetedAbuse = /\b(umma|ummane|ummaye|ummene|ammaye|ammayude)\b.*\b(vidd|mattipikan|kond|kunich|panni)\b/.test(normalized) ||
    /\bninne\b.*\b(thandha|thanda|panni)\b.*\bindak\w*\b/.test(normalized) ||
    /\bninne\b.*\bindak\w*\b.*\b(thandha|thanda)\b/.test(normalized);
  const sexualInvitation = /\b(ente)\b.*\b(koode)\b.*\b(kidakkum|kidannu)\b/.test(normalized);
  const foodContext = /\b(food|eat|eating|breakfast|lunch|dinner|masala|curry|hotel|restaurant|recipe|parotta|chicken|masala dosa|venam|kazhich|kazhikan|thinnu)\b/.test(normalized);
  // "poor" alone and food-related "poori" are deliberately not treated as abuse.
  return hasMyerFamily || hasMyrleVariant || hasOombiVariant ||
    hasKunnaFamily || hasPoorFamily && !foodContext ||
    hasPoori && familyOrSexualContext ||
    candidates.includes("poor") && familyOrSexualContext ||
    familyTargetedAbuse || sexualInvitation;
}

async function applyBadWordModeration(env, liveChatId, message, channelId, username, profileImageUrl, text) {
  const messageId = String(message.id || "");
  if (!messageId || !isBadWordAbuseMessage(text)) return false;

  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS bad_word_strikes (
    channel_id TEXT PRIMARY KEY, username TEXT, strikes INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT
  )`).run();
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS bad_word_moderation_events (
    message_id TEXT PRIMARY KEY, channel_id TEXT NOT NULL, created_at TEXT NOT NULL
  )`).run();
  const event = await env.DB.prepare(`INSERT OR IGNORE INTO bad_word_moderation_events (message_id, channel_id, created_at) VALUES (?, ?, ?)`)
    .bind(messageId, channelId, new Date().toISOString()).run();
  if (!Number(event?.meta?.changes || 0)) {
    // The Worker collector may have processed this message before Apps Script
    // forwards it. Return the existing tier so Emlieey can still announce once,
    // without deducting points or applying a second timeout.
    const existingStrike = await env.DB.prepare(
      "SELECT strikes FROM bad_word_strikes WHERE channel_id = ?"
    ).bind(channelId).first();
    const strike = Math.max(1, Number(existingStrike?.strikes || 1));
    return {
      duplicate: true,
      strike,
      tier: strike === 1 ? 1 : strike === 2 ? 2 : 3,
      timeoutApplied: false
    };
  }

  const strikeNow = new Date().toISOString();
  // Any new violation after 30 minutes of inactivity starts a fresh sequence
  // at warning 1, regardless of the previous strike tier.
  await env.DB.prepare(`INSERT INTO bad_word_strikes (channel_id, username, strikes, updated_at)
    VALUES (?, ?, 1, ?)
    ON CONFLICT(channel_id) DO UPDATE SET username = excluded.username,
      strikes = CASE
        WHEN bad_word_strikes.updated_at IS NOT NULL
          AND (julianday(excluded.updated_at) - julianday(bad_word_strikes.updated_at)) * 86400 >= 1800
        THEN 1
        ELSE bad_word_strikes.strikes + 1
      END,
      updated_at = excluded.updated_at`)
    .bind(channelId, username, strikeNow).run();
  const strikeRow = await env.DB.prepare(`SELECT strikes FROM bad_word_strikes WHERE channel_id = ?`).bind(channelId).first();
  const strike = Math.max(1, Number(strikeRow?.strikes || 1));
  const tier = strike === 1 ? 1 : strike === 2 ? 2 : 3;
  const timeoutSeconds = tier === 1 ? 60 : tier === 2 ? 300 : 1800;
  const pointsDeduction = tier === 1 ? 50 : tier === 2 ? 100 : 400;
  const now = new Date().toISOString();

  // Dashboard chat points are floor(chat_count / 3), so deduct 3 chats per point.
  await env.DB.prepare(`INSERT OR IGNORE INTO chat_users (channel_id, username, profile_image_url, chat_count, last_chat_at)
    VALUES (?, ?, ?, 0, ?)`)
    .bind(channelId, username, profileImageUrl || "", now).run();
  await env.DB.prepare(`UPDATE chat_users SET chat_count = MAX(0, chat_count - ?), username = ?, profile_image_url = ? WHERE channel_id = ?`)
    .bind(pointsDeduction * 3, username, profileImageUrl || "", channelId).run();

  // Emlieey independently detects the same message and posts the warning.
  // Top Chat owns only its own points deduction, strikes and YouTube timeout.
  let timeoutApplied = false;
  try {
    let accessToken = await getYouTubeAccessToken(env);
    if (!accessToken) throw new Error("YouTube OAuth is not connected; reconnect the channel owner account at /oauth/start");
    const banUrl = "https://www.googleapis.com/youtube/v3/liveChat/bans?part=snippet";
    const banBody = JSON.stringify({ snippet: {
      liveChatId,
      type: "temporary",
      banDurationSeconds: timeoutSeconds,
      bannedUserDetails: { channelId }
    } });
    const sendBan = token => fetch(banUrl, {
      method: "POST",
      headers: { "authorization": `Bearer ${token}`, "content-type": "application/json" },
      body: banBody
    });

    let banResponse = await sendBan(accessToken);
    // A token can be revoked while its cached expiry is still in the future.
    // Force one refresh on 401, then retry the timeout exactly once.
    if (banResponse.status === 401) {
      await banResponse.text();
      accessToken = await getYouTubeAccessToken(env, true);
      if (!accessToken) throw new Error("YouTube OAuth refresh returned no access token");
      banResponse = await sendBan(accessToken);
    }
    if (!banResponse.ok) {
      const detail = await banResponse.text();
      throw new Error(`YouTube timeout failed (${banResponse.status}): ${detail}`);
    }
    timeoutApplied = true;
  } catch (error) {
    console.error("Bad-word timeout could not be applied", {
      username, channelId, liveChatId, timeoutSeconds,
      error: String(error?.message || error)
    });
  }

  console.log("Bad-word moderation applied", {
    username, strike, pointsDeduction, timeoutSeconds, timeoutApplied
  });
  return { strike, tier, timeoutApplied };
}

// The cron is the only YouTube chat reader. It saves new messages in chat_inbox;
// this function counts them, so the website costs no chat/video quota.
const INBOX_TABLE_SQL = `CREATE TABLE IF NOT EXISTS chat_inbox (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  live_chat_id TEXT,
  actual_start_time TEXT,
  items TEXT NOT NULL,
  created_at INTEGER NOT NULL
)`;
// Process a larger backlog chunk per collector pass without loading the whole inbox.
const INBOX_MESSAGES_PER_RUN = 500;

async function collectChat(env) {
  await env.DB.prepare(INBOX_TABLE_SQL).run();
  const state = await env.DB.prepare(
    "SELECT live_chat_id, actual_start_time FROM stream_state WHERE id = 1"
  ).first();
  const inbox = (await env.DB.prepare(
    "SELECT id, live_chat_id, actual_start_time, items FROM chat_inbox ORDER BY id LIMIT 500"
  ).all()).results || [];

  if (!inbox.length) {
    if (state?.live_chat_id) await maybeSyncModerators(env, state.live_chat_id, false);
    return;
  }

  // Stream ended
  if (!inbox[0].live_chat_id) {
    await env.DB.prepare(`
      UPDATE stream_state
      SET live_chat_id = NULL, next_page_token = NULL, actual_start_time = NULL, updated_at = ?
      WHERE id = 1
    `).bind(new Date().toISOString()).run();
    await env.DB.prepare(`DELETE FROM live_moderators`).run();
    await env.DB.prepare(`DELETE FROM auto_moderators`).run();
    await env.DB.prepare("DELETE FROM chat_inbox WHERE id = ?").bind(inbox[0].id).run();
    return;
  }

  const liveChatId = inbox[0].live_chat_id;
  const actualStartTime = inbox[0].actual_start_time || state?.actual_start_time || null;
  const messages = [];
  let lastInboxId = inbox[0].id;
  for (const row of inbox) {
    if (row.live_chat_id !== liveChatId || messages.length >= INBOX_MESSAGES_PER_RUN) break;
    messages.push(...JSON.parse(row.items));
    lastInboxId = row.id;
  }

  const isNewStream = state?.live_chat_id !== liveChatId;
  /* ---------------------------------------------------------
     RESET LEADERBOARD ON NEW STREAM
  --------------------------------------------------------- */
  if (isNewStream) {
    await env.DB.prepare(`DELETE FROM rank_movement_state`).run().catch(() => {});
    await env.DB
      .prepare(`
        DELETE FROM chat_users
      `)
      .run();
    await env.DB
      .prepare(`
        DELETE FROM live_moderators
      `)
      .run();
    await env.DB
      .prepare(`
        DELETE FROM auto_moderators
      `)
      .run();
    await env.DB
      .prepare(`
        UPDATE mod_sync_state
        SET
          last_sync_at = NULL,
          live_chat_id = ?,
          top8_signature = NULL
        WHERE id = 1
      `)
      .bind(liveChatId)
      .run();
  }
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS recent_messages (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT,
      profile_image_url TEXT,
      message_text TEXT,
      published_at TEXT
    )
  `).run().catch(() => {});
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS daily_chat_stats (
      day TEXT NOT NULL,
      channel_id TEXT NOT NULL,
      username TEXT,
      profile_image_url TEXT,
      chat_count INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY (day, channel_id)
    )
  `).run().catch(() => {});
  const dailyDay = new Intl.DateTimeFormat("en-CA", {
    timeZone: "Asia/Kolkata",
    year: "numeric",
    month: "2-digit",
    day: "2-digit"
  }).format(new Date());
  /* ---------------------------------------------------------
     USERS — aggregate writes in batches of 10 chat messages.
     Counts are accumulated per viewer; recent messages remain individual.
  --------------------------------------------------------- */
  const pendingUsers = new Map();
  const pendingRecentMessages = [];
  let pendingChatCount = 0;

  async function flushPendingChatWrites() {
    const statements = [];
    for (const user of pendingUsers.values()) {
      statements.push(env.DB.prepare(`
        INSERT INTO chat_users (
          channel_id, username, profile_image_url, chat_count, last_chat_at
        )
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(channel_id)
        DO UPDATE SET
          username = excluded.username,
          profile_image_url = excluded.profile_image_url,
          chat_count = chat_users.chat_count + excluded.chat_count,
          last_chat_at = excluded.last_chat_at
      `).bind(user.channelId, user.username, user.profileImageUrl, user.count, user.lastChatAt));

      statements.push(env.DB.prepare(`
        INSERT INTO daily_chat_stats (day, channel_id, username, profile_image_url, chat_count)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(day, channel_id)
        DO UPDATE SET
          username = excluded.username,
          profile_image_url = excluded.profile_image_url,
          chat_count = daily_chat_stats.chat_count + excluded.chat_count
      `).bind(dailyDay, user.channelId, user.username, user.profileImageUrl, user.count));
    }

    for (const item of pendingRecentMessages) {
      statements.push(env.DB.prepare(`
        INSERT INTO recent_messages (username, profile_image_url, message_text, published_at)
        VALUES (?, ?, ?, ?)
      `).bind(item.username, item.profileImageUrl, item.messageText, item.publishedAt));
    }

    if (statements.length) await env.DB.batch(statements);
    pendingUsers.clear();
    pendingRecentMessages.length = 0;
    pendingChatCount = 0;
  }

  for (const message of messages) {
    const author = message.authorDetails || {};
    const snippet = message.snippet || {};
    const channelId = author.channelId || "";
    const username = (author.displayName || "").trim().replace(/^@/, "");
    const profileImageUrl = author.profileImageUrl || "";

    if (!channelId || !username || isBlockedUser(username)) continue;

    const type = snippet.type || "";
    if (type && ![
      "textMessageEvent",
      "superChatEvent",
      "superStickerEvent",
      "membershipGiftingEvent",
      "memberMilestoneChatEvent",
      "newSponsorEvent"
    ].includes(type)) continue;

    const chatTime = snippet.publishedAt || new Date().toISOString();
    const displayMessage = String(
      snippet.displayMessage || snippet.textMessageDetails?.messageText || ""
    ).trim();

    const loginMatch = type === "textMessageEvent" ? displayMessage.match(/^!login\s+(\d{4})$/i) : null;
    if (loginMatch) {
      await env.DB.prepare("UPDATE viewer_login_codes SET claimed_channel_id=?, claimed_username=? WHERE code=? AND claimed_channel_id IS NULL AND used_at IS NULL AND expires_at>?")
        .bind(channelId,username,loginMatch[1],Date.now()).run();
      continue;
    }

    if (type === "textMessageEvent" && displayMessage) {
      // Commit earlier chat increments before moderation deducts chat points.
      await flushPendingChatWrites();
      const moderated = await applyBadWordModeration(
        env, liveChatId, message, channelId, username, profileImageUrl, displayMessage
      );
      if (moderated) {
        pendingRecentMessages.push({
          username, profileImageUrl,
          messageText: displayMessage.slice(0, 140),
          publishedAt: chatTime
        });
        if (pendingRecentMessages.length >= 10) await flushPendingChatWrites();
        continue;
      }
    }

    const existing = pendingUsers.get(channelId);
    if (existing) {
      existing.count += 1;
      existing.username = username;
      existing.profileImageUrl = profileImageUrl;
      existing.lastChatAt = chatTime;
    } else {
      pendingUsers.set(channelId, {
        channelId, username, profileImageUrl, count: 1, lastChatAt: chatTime
      });
    }
    pendingChatCount += 1;

    if (displayMessage) {
      pendingRecentMessages.push({
        username, profileImageUrl,
        messageText: displayMessage.slice(0, 140),
        publishedAt: chatTime
      });
    }

    if (pendingChatCount >= 10 || pendingRecentMessages.length >= 10) {
      await flushPendingChatWrites();
    }
  }

  // Flush the final partial batch too; no chats are lost at page boundaries.
  await flushPendingChatWrites();
  await env.DB.prepare(`
    DELETE FROM recent_messages
    WHERE id NOT IN (
      SELECT id FROM recent_messages ORDER BY id DESC LIMIT 25
    )
  `).run().catch(() => {});
  /* ---------------------------------------------------------
     SAVE STREAM STATE
  --------------------------------------------------------- */
  await env.DB
    .prepare(`
      UPDATE stream_state
      SET
        live_chat_id = ?,
        next_page_token = NULL,
        actual_start_time = ?,
        updated_at = ?
      WHERE id = 1
    `)
    .bind(
      liveChatId,
      actualStartTime,
      new Date().toISOString()
    )
    .run();

  await env.DB.prepare("DELETE FROM chat_inbox WHERE id <= ?").bind(lastInboxId).run();

  /* ---------------------------------------------------------
     DAILY RANK MOVEMENT TRACKING + EMLIEEY ANNOUNCEMENT
     Movement state persists for the full India calendar day.
  --------------------------------------------------------- */
  try {
    await updateDailyRankMovements(env);
  } catch (error) {
    console.error("Daily rank movement update failed", error);
  }

  /* ---------------------------------------------------------
     MODERATOR SYNC
  --------------------------------------------------------- */
  try {
    await maybeSyncModerators(
      env,
      liveChatId,
      isNewStream
    );
  } catch (error) {
    console.error("Moderator sync failed", error);
  }
}
/* =========================================================
   MODERATOR DATA
========================================================= */
async function getModerators(env) {
  const result =
    await env.DB
      .prepare(`
        SELECT
          lm.channel_id,
          lm.username,
          lm.profile_image_url,
          lm.youtube_moderator_id,
          lm.live_chat_id,
          mo.given_by,
          lm.updated_at
        FROM live_moderators lm
        LEFT JOIN mod_overrides mo
          ON mo.channel_id =
             lm.channel_id
        ORDER BY
          lm.username COLLATE NOCASE ASC
      `)
      .all();
  return result.results || [];
}

/* =========================================================
   DAILY RANK MOVEMENT TRACKER
========================================================= */
async function updateDailyRankMovements(env) {
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS rank_movement_state (
      channel_id TEXT PRIMARY KEY,
      day TEXT NOT NULL,
      username TEXT,
      current_rank INTEGER NOT NULL,
      points INTEGER NOT NULL DEFAULT 0,
      movement TEXT,
      movement_delta INTEGER NOT NULL DEFAULT 0,
      movement_points INTEGER NOT NULL DEFAULT 0
    )
  `).run();

  const day = new Intl.DateTimeFormat("en-CA", {
    timeZone: "Asia/Kolkata", year: "numeric", month: "2-digit", day: "2-digit"
  }).format(new Date());
  const users = await getRankedUsers(env);
  const saved = await env.DB.prepare(`
    SELECT channel_id, current_rank, day FROM rank_movement_state
  `).all();
  const previousRows = saved.results || [];
  const sameDay = previousRows.length > 0 && previousRows.every(row => row.day === day);

  if (!sameDay) {
    const statements = [env.DB.prepare(`DELETE FROM rank_movement_state`)];
    for (let i = 0; i < users.length; i++) {
      const user = users[i];
      const points = Math.floor((Number(user.chat_count) || 0) / 3);
      statements.push(env.DB.prepare(`
        INSERT INTO rank_movement_state
          (channel_id, day, username, current_rank, points, movement, movement_delta, movement_points)
        VALUES (?, ?, ?, ?, ?, NULL, 0, 0)
      `).bind(user.channel_id, day, user.username || "", i + 1, points));
    }
    await env.DB.batch(statements);
    return; // First collection of the day establishes the baseline only.
  }

  const previousById = new Map(previousRows.map(row => [row.channel_id, row]));
  const previousByRank = new Map(previousRows.map(row => [Number(row.current_rank), row]));
  const currentById = new Map(users.map((user, index) => [user.channel_id, { user, rank: index + 1 }]));
  const movements = [];
  const announcedPairs = new Set();
  const changedRankStatements = [];

  for (let i = 0; i < users.length; i++) {
    const user = users[i];
    const rank = i + 1;
    const points = Math.floor((Number(user.chat_count) || 0) / 3);
    const previous = previousById.get(user.channel_id);

    if (!previous) {
      changedRankStatements.push(env.DB.prepare(`
        INSERT INTO rank_movement_state
          (channel_id, day, username, current_rank, points, movement, movement_delta, movement_points)
        VALUES (?, ?, ?, ?, ?, NULL, 0, 0)
      `).bind(user.channel_id, day, user.username || "", rank, points));
      continue;
    }

    const previousRank = Number(previous.current_rank);
    if (previousRank === rank) continue; // No rank change = no D1 write.

    const delta = Math.abs(previousRank - rank);
    const movement = rank < previousRank ? "up" : "down";
    if (movement === "up") {
      const displaced = previousByRank.get(rank);
      const displacedNow = displaced && currentById.get(displaced.channel_id);
      const pairKey = displaced && [user.channel_id, displaced.channel_id].sort().join(":");
      if (displaced && displaced.channel_id !== user.channel_id && displacedNow &&
          displacedNow.rank > rank && !announcedPairs.has(pairKey)) {
        announcedPairs.add(pairKey);
        movements.push({
          username: String(user.username || "").trim().replace(/^@+/, ""),
          direction: "up",
          rankDelta: Math.abs(previousRank - rank)
        });
        movements.push({
          username: String(displaced.username || "").trim().replace(/^@+/, ""),
          direction: "down",
          rankDelta: Math.abs(Number(displaced.current_rank) - displacedNow.rank)
        });
      }
    }

    changedRankStatements.push(env.DB.prepare(`
      UPDATE rank_movement_state
      SET day = ?, username = ?, current_rank = ?, points = ?,
          movement = ?, movement_delta = ?, movement_points = ?
      WHERE channel_id = ?
    `).bind(day, user.username || "", rank, points, movement, delta, points, user.channel_id));
  }

  if (changedRankStatements.length) await env.DB.batch(changedRankStatements);
  if (movements.length) await announceRankMovementsToEmlee(env, movements);
}

async function announceRankMovementsToEmlee(env, movements) {
  if (!env.EMLEE_API_URL || !env.EMLEE_API_TOKEN || !movements.length) return;
  try {
    const response = await fetch(env.EMLEE_API_URL, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        token: env.EMLEE_API_TOKEN,
        action: "rank_movement",
        movements
      })
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok || !result.ok) {
      console.error("Emlee rank movement announcement was not confirmed", response.status, result);
    }
  } catch (error) {
    console.error("Emlee rank movement announcement failed", error);
  }
}

/* =========================================================
   MODERATOR GIVER IDENTITY
   Store the giver's immutable YouTube channel ID, not their
   changeable display name/handle.
========================================================= */
let modOverrideIdentityReady = false;
async function ensureModOverrideIdentityColumn(env) {
  if (modOverrideIdentityReady) return;
  const columns = await env.DB.prepare("PRAGMA table_info(mod_overrides)").all();
  const hasColumn = (columns.results || []).some(column => column.name === "given_by_channel_id");
  if (!hasColumn) {
    await env.DB.prepare("ALTER TABLE mod_overrides ADD COLUMN given_by_channel_id TEXT").run();
  }
  // Backfill older rows by matching the saved giver name to chat_users.
  await env.DB.prepare(`
    UPDATE mod_overrides
    SET given_by_channel_id = (
      SELECT cu.channel_id
      FROM chat_users cu
      WHERE LOWER(LTRIM(TRIM(cu.username), '@')) = LOWER(LTRIM(TRIM(mod_overrides.given_by), '@'))
      LIMIT 1
    )
    WHERE given_by_channel_id IS NULL
      AND given_by IS NOT NULL
      AND TRIM(given_by) <> ''
  `).run();
  modOverrideIdentityReady = true;
}

/* =========================================================
   GET RANKED USERS
========================================================= */
async function getRankedUsers(env) {
  const result =
    await env.DB
      .prepare(`
        SELECT
          channel_id,
          username,
          profile_image_url,
          chat_count,
          last_chat_at
        FROM chat_users
        ORDER BY
          chat_count DESC,
          last_chat_at DESC
      `)
      .all();
  return result.results || [];
}
/* =========================================================
   YOUTUBE MODERATOR LIST
========================================================= */
async function listYouTubeModerators(
  env,
  liveChatId
) {
  const accessToken =
    await getYouTubeAccessToken(env);
  if (!accessToken) {
    return null;
  }
  const url =
    "https://www.googleapis.com/youtube/v3/liveChat/moderators" +
    "?part=id,snippet" +
    "&maxResults=50" +
    "&liveChatId=" +
    encodeURIComponent(liveChatId);
  const response =
    await fetch(url, {
      headers: {
        Authorization:
          `Bearer ${accessToken}`
      }
    });
  if (!response.ok) {
    const text =
      await response.text();
    throw new Error(
      "youtube moderator list error: " +
      response.status +
      " " +
      text
    );
  }
  const data =
    await response.json();
  return data.items || [];
}
/* =========================================================
   ADD YOUTUBE MODERATOR
========================================================= */
async function addYouTubeModerator(
  env,
  liveChatId,
  channelId
) {
  const accessToken =
    await getYouTubeAccessToken(env);
  if (!accessToken) {
    throw new Error(
      "youtube oauth is not connected"
    );
  }
  const response =
    await fetch(
      "https://www.googleapis.com/youtube/v3/liveChat/moderators?part=snippet",
      {
        method: "POST",
        headers: {
          Authorization:
            `Bearer ${accessToken}`,
          "content-type":
            "application/json"
        },
        body: JSON.stringify({
          snippet: {
            liveChatId,
            moderatorDetails: {
              channelId
            }
          }
        })
      }
    );
  if (
    response.ok ||
    response.status === 409
  ) {
    if (response.ok) {
      return await response.json();
    }
    return null;
  }
  const text =
    await response.text();
  if (
    text.toLowerCase()
      .includes("already")
  ) {
    return null;
  }
  throw new Error(
    "youtube moderator add error: " +
    response.status +
    " " +
    text
  );
}
/* =========================================================
   DELETE YOUTUBE MODERATOR
========================================================= */
async function deleteYouTubeModerator(
  env,
  moderatorResourceId
) {
  const accessToken =
    await getYouTubeAccessToken(env);
  if (!accessToken) {
    throw new Error(
      "youtube oauth is not connected"
    );
  }
  const url =
    "https://www.googleapis.com/youtube/v3/liveChat/moderators" +
    "?id=" +
    encodeURIComponent(
      moderatorResourceId
    );
  const response =
    await fetch(url, {
      method: "DELETE",
      headers: {
        Authorization:
          `Bearer ${accessToken}`
      }
    });
  if (
    response.ok ||
    response.status === 404
  ) {
    return true;
  }
  const text =
    await response.text();
  throw new Error(
    "youtube moderator delete error: " +
    response.status +
    " " +
    text
  );
}
/* =========================================================
   MODERATOR SYNC
========================================================= */
async function maybeSyncModerators(
  env,
  liveChatId,
  force
) {
  const state =
    await env.DB
      .prepare(`
        SELECT
          last_sync_at,
          live_chat_id,
          top8_signature
        FROM mod_sync_state
        WHERE id = 1
      `)
      .first();
  const now =
    Date.now();
  const lastSync =
    Number(
      state?.last_sync_at || 0
    );
  // Re-check the Top 8 signature before applying the normal sync interval.
  // This lets moderator changes follow rank changes instead of waiting 10 minutes.
  const rankedUsers = await getRankedUsers(env);
  const currentTop8Signature = rankedUsers
    .filter(user => !isBlockedUser(user.username))
    .slice(0, 8)
    .map(user => user.channel_id)
    .join(',');
  const top8Changed =
    state?.live_chat_id === liveChatId &&
    String(state?.top8_signature || '') !== currentTop8Signature;
  if (
    !force &&
    !top8Changed &&
    state?.live_chat_id === liveChatId &&
    now - lastSync < MOD_SYNC_INTERVAL_MS
  ) {
    return;
  }
  await syncModerators(
    env,
    liveChatId
  );
}
/* =========================================================
   FULL MODERATOR SYNC
========================================================= */
async function syncModerators(env, liveChatId) {
  const currentMods = await listYouTubeModerators(env, liveChatId);
  if (currentMods === null) return;

  const currentMap = new Map();
  for (const item of currentMods) {
    const details = item.snippet?.moderatorDetails || {};
    const channelId = details.channelId || '';
    if (!channelId) continue;
    currentMap.set(channelId, {
      resourceId: item.id,
      username: details.displayName || '',
      profileImageUrl: details.profileImageUrl || ''
    });
  }

  const users = await getRankedUsers(env);
  const top8 = users
    .filter(user => !isBlockedUser(user.username))
    .slice(0, 8);
  const top8Map = new Map(top8.map(user => [user.channel_id, user]));
  const top8Signature = top8.map(user => user.channel_id).join(',');

  const previousResult = await env.DB.prepare(`
    SELECT channel_id, username, youtube_moderator_id
    FROM live_moderators
    WHERE live_chat_id = ?
  `).bind(liveChatId).all();
  const previousMap = new Map(
    (previousResult.results || []).map(row => [row.channel_id, row])
  );

  const autoResult = await env.DB.prepare(`
    SELECT channel_id, username, youtube_moderator_id, live_chat_id
    FROM auto_moderators
    WHERE live_chat_id = ?
  `).bind(liveChatId).all();
  const autoMods = autoResult.results || [];
  const autoMap = new Map(autoMods.map(row => [row.channel_id, row]));

  const overrideResult = await env.DB.prepare(`
    SELECT channel_id, username, mode, given_by
    FROM mod_overrides
  `).all();
  const overrideMap = new Map(
    (overrideResult.results || []).map(row => [row.channel_id, row])
  );

  for (const [channelId, previous] of previousMap.entries()) {
    if (currentMap.has(channelId)) continue;
    if (top8Map.has(channelId)) {
      await env.DB.prepare(`
        INSERT OR REPLACE INTO mod_overrides
          (channel_id, username, mode, given_by, updated_at)
        VALUES (?, ?, 'force_remove', NULL, datetime('now'))
      `).bind(channelId, previous.username || top8Map.get(channelId)?.username || '').run();
      overrideMap.set(channelId, {
        channel_id: channelId,
        username: previous.username || top8Map.get(channelId)?.username || '',
        mode: 'force_remove',
        given_by: null
      });
      await env.DB.prepare(`
        DELETE FROM auto_moderators WHERE channel_id = ?
      `).bind(channelId).run();
      autoMap.delete(channelId);
    } else if (overrideMap.get(channelId)?.mode === 'force_add') {
      await env.DB.prepare(`
        DELETE FROM mod_overrides WHERE channel_id = ?
      `).bind(channelId).run();
      overrideMap.delete(channelId);
    }
  }

  for (const [channelId, autoMod] of autoMap.entries()) {
    if (!top8Map.has(channelId) || currentMap.has(channelId)) continue;
    if (overrideMap.get(channelId)?.mode === 'force_remove') continue;
    await env.DB.prepare(`
      INSERT OR REPLACE INTO mod_overrides
        (channel_id, username, mode, given_by, updated_at)
      VALUES (?, ?, 'force_remove', NULL, datetime('now'))
    `).bind(channelId, autoMod.username || '').run();
    overrideMap.set(channelId, {
      channel_id: channelId,
      username: autoMod.username || '',
      mode: 'force_remove',
      given_by: null
    });
    await env.DB.prepare(`
      DELETE FROM auto_moderators WHERE channel_id = ?
    `).bind(channelId).run();
    autoMap.delete(channelId);
  }

  for (const [channelId, override] of overrideMap.entries()) {
    if (override.mode !== 'force_remove' || !currentMap.has(channelId)) continue;
    await env.DB.prepare(`
      DELETE FROM mod_overrides WHERE channel_id = ?
    `).bind(channelId).run();
    await env.DB.prepare(`
      DELETE FROM auto_moderators WHERE channel_id = ?
    `).bind(channelId).run();
    overrideMap.delete(channelId);
    autoMap.delete(channelId);
  }

  for (const [channelId, override] of overrideMap.entries()) {
    if (override.mode !== 'force_add' || currentMap.has(channelId)) continue;
    try {
      const added = await addYouTubeModerator(env, liveChatId, channelId);
      if (added) {
        const details = added.snippet?.moderatorDetails || {};
        await announceEmleeModeratorChange(env, "mod", details.displayName || override.username || channelId);
        currentMap.set(channelId, {
          resourceId: added.id,
          username: details.displayName || override.username || '',
          profileImageUrl: details.profileImageUrl || ''
        });
      }
    } catch (error) {
      console.error('manual force add failed', override.username, error);
    }
  }

  for (const user of top8) {
    if (currentMap.has(user.channel_id)) continue;
    if (overrideMap.get(user.channel_id)?.mode === 'force_remove') continue;
    try {
      const added = await addYouTubeModerator(env, liveChatId, user.channel_id);
      if (added) {
        const details = added.snippet?.moderatorDetails || {};
        await announceEmleeModeratorChange(env, "mod", details.displayName || user.username || user.channel_id);
        currentMap.set(user.channel_id, {
          resourceId: added.id,
          username: details.displayName || user.username,
          profileImageUrl: details.profileImageUrl || user.profile_image_url || ''
        });
        await env.DB.prepare(`
          INSERT OR REPLACE INTO auto_moderators
            (channel_id, username, youtube_moderator_id, live_chat_id, updated_at)
          VALUES (?, ?, ?, ?, datetime('now'))
        `).bind(user.channel_id, user.username, added.id, liveChatId).run();
        autoMap.set(user.channel_id, {
          channel_id: user.channel_id,
          username: user.username,
          youtube_moderator_id: added.id,
          live_chat_id: liveChatId
        });
      }
    } catch (error) {
      console.error('top8 auto add failed', user.username, error);
    }
  }

  for (const [channelId, autoMod] of autoMap.entries()) {
    if (top8Map.has(channelId)) continue;
    const current = currentMap.get(channelId);
    if (current) {
      try {
        await deleteYouTubeModerator(env, current.resourceId || autoMod.youtube_moderator_id);
        await announceEmleeModeratorChange(env, "unmod", current.username || autoMod.username || channelId);
        currentMap.delete(channelId);
      } catch (error) {
        console.error('top8 auto remove failed', autoMod.username, error);
        continue;
      }
    }
    await env.DB.prepare(`
      DELETE FROM auto_moderators WHERE channel_id = ?
    `).bind(channelId).run();
    autoMap.delete(channelId);
  }

  await env.DB.prepare(`
    DELETE FROM live_moderators WHERE live_chat_id = ?
  `).bind(liveChatId).run();

  for (const [channelId, moderator] of currentMap.entries()) {
    if (isBlockedUser(moderator.username)) continue;
    await env.DB.prepare(`
      INSERT OR REPLACE INTO live_moderators
        (channel_id, username, profile_image_url, youtube_moderator_id, live_chat_id, updated_at)
      VALUES (?, ?, ?, ?, ?, datetime('now'))
    `).bind(
      channelId,
      moderator.username || '',
      moderator.profileImageUrl || '',
      moderator.resourceId || '',
      liveChatId
    ).run();
  }

  await env.DB.prepare(`
    UPDATE mod_sync_state
    SET last_sync_at = ?, live_chat_id = ?, top8_signature = ?
    WHERE id = 1
  `).bind(Date.now(), liveChatId, top8Signature).run();
}
/* =========================================================
   EMLIEEY APPS SCRIPT DATA + ANNOUNCEMENTS
========================================================= */
async function callEmleeShopApi(env, payload) {
  if (!env.EMLEE_API_URL || !env.EMLEE_API_TOKEN) return { ok: false, error: "shop_not_configured" };
  try {
    const response = await fetch(env.EMLEE_API_URL, {
      method: "POST",
      headers: { "content-type": "application/json", "cache-control": "no-store" },
      body: JSON.stringify({ ...payload, token: env.EMLEE_API_TOKEN })
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) return { ok: false, error: data.error || "emlee_api_unavailable" };
    return data;
  } catch (error) {
    console.error("Emlee shop API failed", error);
    return { ok: false, error: "emlee_api_unavailable" };
  }
}

async function getEmleeViewerStats(env) {
  if (!env.EMLEE_API_URL || !env.EMLEE_API_TOKEN) return new Map();
  try {
    const response = await fetch(env.EMLEE_API_URL, {
      method: "POST",
      headers: { "content-type": "application/json", "cache-control": "no-store" },
      body: JSON.stringify({ action: "viewers", token: env.EMLEE_API_TOKEN })
    });
    if (!response.ok) throw new Error("Emlee API HTTP " + response.status);
    const data = await response.json();
    const stats = new Map();
    const channelStats = new Map();
    (data.viewers || []).forEach(user => {
      const channelId = String(user.channelId || "").trim();
      if (!channelId) return;
      if (!channelStats.has(channelId)) channelStats.set(channelId, []);
      channelStats.get(channelId).push(user);
    });
    // YouTube channel ID is the sole viewer identity. Legacy duplicate
    // Apps Script wallet records are grouped without double-counting balances.
    for (const [channelId, records] of channelStats) {
      const ordered = records.slice().sort((a, b) =>
        Number(b.gems || 0) - Number(a.gems || 0) ||
        Number(b.xp || 0) - Number(a.xp || 0)
      );
      const canonical = ordered[0] || null;
      if (canonical) {
        const merged = {
          ...canonical,
          channel_id: channelId,
          gems: Math.max(0, ...records.map(row => Number(row.gems || 0)).filter(Number.isFinite)),
          xp: Math.max(0, ...records.map(row => Number(row.xp || 0)).filter(Number.isFinite)),
          wins: Math.max(0, ...records.map(row => Number(row.wins || 0)).filter(Number.isFinite)),
          messages: Math.max(0, ...records.map(row => Number(row.messages || 0)).filter(Number.isFinite)),
          streak: Math.max(0, ...records.map(row => Number(row.streak || 0)).filter(Number.isFinite)),
          achievements: [...new Set(records.flatMap(row => Array.isArray(row.achievements) ? row.achievements : []))]
        };
        merged.gameStats = Object.assign({}, ...records.map(row => row.gameStats && typeof row.gameStats === "object" ? row.gameStats : {}));
        for (const game of Object.keys(merged.gameStats)) {
          merged.gameStats[game] = Math.max(0, ...records.map(row => Number(row.gameStats?.[game] || 0)).filter(Number.isFinite));
        }
        stats.set("channel:" + channelId, merged);
        if (records.length > 1) {
          console.warn("Apps Script duplicate viewer wallets grouped for dashboard", {
            channelId,
            rows: records.length,
            selectedGems: merged.gems
          });
        }
      }
    }
    return stats;
  } catch (error) {
    console.error("Emlee stats integration failed", error);
    return new Map();
  }
}
let supabaseGemsCache = {
  expiresAt: 0,
  result: null
};

async function getSupabaseGemsStats(env, forceRefresh = false) {
  const supabaseUrl = String(env.SUPABASE_URL || "").trim().replace(/\/+$/, "");
  const supabaseKey = String(env.SUPABASE_SERVICE_ROLE_KEY || env.SUPABASE_SECRET_KEY || "").trim();
  if (!supabaseUrl || !supabaseKey) {
    return { configured: false, connected: false, rows: [], stats: new Map(), error: "missing_config" };
  }

  if (!forceRefresh && supabaseGemsCache.result && Date.now() < supabaseGemsCache.expiresAt) {
    return supabaseGemsCache.result;
  }

  try {
    const response = await fetch(
      supabaseUrl + "/rest/v1/users?select=channel_id,username,gems",
      {
        method: "GET",
        headers: {
          apikey: supabaseKey,
          Authorization: "Bearer " + supabaseKey,
          Accept: "application/json",
          "Cache-Control": "no-store"
        }
      }
    );
    if (!response.ok) {
      const detail = await response.text();
      throw new Error("Supabase REST HTTP " + response.status + ": " + detail.slice(0, 300));
    }

    const data = await response.json();
    if (!Array.isArray(data)) throw new Error("Supabase users response was not an array");

    const stats = new Map();
    const rows = [];
    const channelRows = new Map();
    for (const row of data) {
      const channelId = String(row.channel_id || "").trim();
      if (!channelId) continue;
      if (!channelRows.has(channelId)) channelRows.set(channelId, []);
      channelRows.get(channelId).push(row);
    }
    for (const [channelId, records] of channelRows) {
      const ordered = records.slice().sort((a, b) => Number(b.gems || 0) - Number(a.gems || 0));
      const canonical = ordered[0] || {};
      const normalized = {
        channel_id: channelId,
        username: String(canonical.username || records.find(row => row.username)?.username || "").trim().replace(/^@+/, ""),
        gems: Math.max(0, ...records.map(row => Number(row.gems || 0)).filter(Number.isFinite))
      };
      rows.push(normalized);
      stats.set("channel:" + channelId, normalized);
      if (records.length > 1) {
        console.warn("Supabase duplicate Gems rows grouped for dashboard", {
          channelId,
          rows: records.length,
          gems: normalized.gems
        });
      }
    }

    const result = { configured: true, connected: true, rows, stats, error: null };
    supabaseGemsCache = { result, expiresAt: Date.now() + 30000 };
    return result;
  } catch (error) {
    console.error("Supabase Gems integration failed", error);
    const result = {
      configured: true,
      connected: false,
      rows: [],
      stats: new Map(),
      error: String(error?.message || error)
    };
    supabaseGemsCache = { result, expiresAt: Date.now() + 10000 };
    return result;
  }
}

async function announceEmleeModeratorChange(env, action, username) {
  if (!env.EMLEE_API_URL || !env.EMLEE_API_TOKEN) return;
  const message = action === "mod"
    ? "welcome " + username + " to the moderator team!"
    : username + " is no longer a moderator. thank you for helping the chat!";
  try {
    const response = await fetch(env.EMLEE_API_URL, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ token: env.EMLEE_API_TOKEN, action: "announce", message })
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok || !result.ok) {
      console.error("Emlee moderator announcement was not confirmed", response.status, result);
    }
  } catch (error) {
    console.error("Emlee moderator announcement failed", error);
  }
}
/* =========================================================
   DASHBOARD DATA (Website Visit Quota Optimized)
========================================================= */
let viewerCountCache = { videoId: "", value: 0, checkedAt: 0 };
async function getDashboard(env) {
  await ensureModOverrideIdentityColumn(env);
  const videoId = getVideoId(env);
  
  // വെബ്സൈറ്റ് വിസിറ്റ് ചെയ്യുമ്പോൾ ഓരോതവണയും യൂട്യൂബ് API കോൾ അടിക്കുന്നത് ഒഴിവാക്കാൻ 
  // D1 ഡാറ്റാബേസിൽ ഉള്ള വിവരങ്ങൾ വെച്ച് ഡാഷ്‌ബോർഡ് കാഷെ ചെയ്ത രൂപത്തിൽ നൽകുന്നു.
  const cachedState = await env.DB.prepare(`
    SELECT live_chat_id, updated_at, actual_start_time FROM stream_state WHERE id = 1
  `).first();

  let live = !!cachedState?.live_chat_id;
  let title = "live stream active";
  let actualStartTime = cachedState?.actual_start_time || null;
  let concurrentViewers = 0;
  if (live && env.YOUTUBE_API_KEY) {
    if (viewerCountCache.videoId === videoId && Date.now() - viewerCountCache.checkedAt < 60000) {
      concurrentViewers = viewerCountCache.value;
    } else {
      try {
        const viewerResponse = await fetch("https://www.googleapis.com/youtube/v3/videos?part=liveStreamingDetails&fields=" + encodeURIComponent("items(liveStreamingDetails(concurrentViewers))") + "&id=" + encodeURIComponent(videoId) + "&key=" + encodeURIComponent(env.YOUTUBE_API_KEY));
        if (viewerResponse.ok) {
          const viewerData = await viewerResponse.json();
          concurrentViewers = Number(viewerData?.items?.[0]?.liveStreamingDetails?.concurrentViewers || 0);
          viewerCountCache = { videoId, value: concurrentViewers, checkedAt: Date.now() };
        } else console.error("YouTube concurrent viewer lookup failed", viewerResponse.status);
      } catch (error) { console.error("YouTube concurrent viewer lookup failed", String(error?.message || error)); }
    }
  }

  // API കോളിന്റെ ആവൃത്തി കുറയ്ക്കാൻ സ്ട്രീം ഡീറ്റെയിൽസ് ലോക്കൽ ഡാറ്റയിൽ നിന്ന് എടുക്കുന്നു
  const users = await getRankedUsers(env);
  const [emleeStats, supabaseGems] = await Promise.all([
    getEmleeViewerStats(env),
    getSupabaseGemsStats(env)
  ]);

  // Supabase is the authoritative Gems source; keep the existing Apps Script
  // viewer stats for XP, levels, achievements, game stats and shop inventory.
  // Match only by immutable YouTube channel ID, never by display name.
  if (supabaseGems.connected) {
    for (const [channelKey, wallet] of supabaseGems.stats) {
      const existing = emleeStats.get(channelKey) || {};
      emleeStats.set(channelKey, {
        ...existing,
        gems: Number(wallet.gems || 0)
      });
    }
  }

  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS managing_moderators (
      channel_id TEXT PRIMARY KEY,
      username TEXT NOT NULL,
      profile_image_url TEXT DEFAULT '',
      updated_at TEXT DEFAULT (datetime('now'))
    )
  `).run();
  const moderatorsResult = await env.DB.prepare(`
    SELECT channel_id, username, profile_image_url, youtube_moderator_id FROM live_moderators
  `).all();
  const moderators = moderatorsResult.results || [];
  const moderatorMap = new Map();
  for (const moderator of moderators) moderatorMap.set(moderator.channel_id, moderator);
  const managingResult = await env.DB.prepare(`
    SELECT channel_id, username, profile_image_url FROM managing_moderators
  `).all();
  const managingModeratorMap = new Map((managingResult.results || []).map(row => [row.channel_id, row]));

  const overrideResult =
    await env.DB
      .prepare(`
        SELECT
          channel_id,
          username,
          given_by,
          given_by_channel_id,
          mode
        FROM mod_overrides
      `)
      .all();
  const overrides =
    overrideResult.results ||
    [];
  const overrideMap =
    new Map();
  for (const override of overrides) {
    overrideMap.set(
      override.channel_id,
      override
    );
  }

  const eligibleTop8Ids = new Set(
    users
      .filter(user => !isBlockedUser(user.username))
      .slice(0, 8)
      .map(user => user.channel_id)
  );
  const gaveToMap = new Map();
  const gaveToNameFallback = new Map();
  for (const override of overrides) {
    if (String(override.mode || "").toLowerCase() !== "force_add") continue;
    const targetName = String(override.username || "").replace(/^@+/, "");
    if (override.given_by_channel_id) {
      const giverId = String(override.given_by_channel_id);
      if (!gaveToMap.has(giverId)) gaveToMap.set(giverId, []);
      gaveToMap.get(giverId).push(targetName);
    } else if (override.given_by) {
      const giverName = String(override.given_by).trim().replace(/^@+/, "").toLowerCase();
      if (giverName) {
        if (!gaveToNameFallback.has(giverName)) gaveToNameFallback.set(giverName, []);
        gaveToNameFallback.get(giverName).push(targetName);
      }
    }
  }
  let rankMovementRows = [];
  try {
    const movementDay = new Intl.DateTimeFormat("en-CA", {
      timeZone: "Asia/Kolkata", year: "numeric", month: "2-digit", day: "2-digit"
    }).format(new Date());
    const movementResult = await env.DB.prepare(`
      SELECT channel_id, movement, movement_delta, movement_points
      FROM rank_movement_state WHERE day = ?
    `).bind(movementDay).all();
    rankMovementRows = movementResult.results || [];
  } catch (e) { rankMovementRows = []; }
  const rankMovementMap = new Map(rankMovementRows.map(row => [row.channel_id, row]));

  const rankedUsers =
    users.map(
      (user, index) => {
        const rank =
          index + 1;
        const moderator = moderatorMap.get(user.channel_id) || null;
        const managingModerator = managingModeratorMap.get(user.channel_id) || null;
        const override =
          overrideMap.get(
            user.channel_id
          ) || null;
        const emleeChannelId = String(user.channel_id || "").trim();
        // All wallet stats are resolved only by immutable YouTube channel ID.
        // Username changes can never switch a viewer to another wallet.
        const emlee = emleeStats.get("channel:" + emleeChannelId) || {};
        const rankMovement = rankMovementMap.get(user.channel_id) || {};
        return {
          rank,
          rankMovement: rankMovement.movement || null,
          rankMovementDelta: Number(rankMovement.movement_delta || 0),
          rankMovementPoints: Number(rankMovement.movement_points || 0),
          channelId:
            user.channel_id,
          username:
            String(
              user.username || ""
            )
              .trim()
              .replace(
                /^@+/,
                ""
              ),
          profileImageUrl:
            user.profile_image_url ||
            moderator?.profile_image_url ||
            "",
          chatCount:
            Number(user.chat_count) || 0,
          chatPoints:
            Math.floor((Number(user.chat_count) || 0) / 3),
          gems: Number(emlee.gems || 0),
          xp: Number(emlee.xp || 0),
          level: Number(emlee.level || (Math.floor(Number(emlee.xp || 0) / 10) + 1)),
          achievements: Array.isArray(emlee.achievements) ? emlee.achievements : [],
          gamesPlayed: Number(emlee.wins || 0),
          gameStats: emlee.gameStats && typeof emlee.gameStats === "object" ? emlee.gameStats : {},
          streak: Number(emlee.streak || 0),
          emleeMessages: Number(emlee.messages || 0),
          shopInventory: emlee.shopInventory && typeof emlee.shopInventory === "object" ? emlee.shopInventory : {},
          lastChatAt:
            user.last_chat_at ||
            null,
          isTop8:
            eligibleTop8Ids.has(user.channel_id),
          isModerator: !!moderator || !!managingModerator,
          isManagingModerator: !!managingModerator,
          moderatorGivenBy:
            moderator &&
            override?.given_by
              ? override.given_by
              : null,
          moderatorGaveTo:
            gaveToMap.get(String(user.channel_id || "")) ||
            gaveToNameFallback.get(String(user.username || "").trim().replace(/^@+/, "").toLowerCase()) ||
            []
        };
      }
    );
  let mvpOfTheDay = null;
  try {
    const mvpDay = new Intl.DateTimeFormat("en-CA", {
      timeZone: "Asia/Kolkata",
      year: "numeric",
      month: "2-digit",
      day: "2-digit"
    }).format(new Date());
    mvpOfTheDay = await env.DB.prepare(`
      SELECT username, profile_image_url, chat_count
      FROM daily_chat_stats
      WHERE day = ?
      ORDER BY chat_count DESC, username COLLATE NOCASE ASC
      LIMIT 1
    `).bind(mvpDay).first();
  } catch (e) {
    mvpOfTheDay = null;
  }
  let recentMessages = [];
  try {
    const recentRes = await env.DB.prepare(`
      SELECT username, profile_image_url, message_text, published_at
      FROM recent_messages
      ORDER BY id DESC
      LIMIT 15
    `).all();
    recentMessages = (recentRes.results || []).reverse();
  } catch (e) {
    recentMessages = [];
  }
  return {
    live,
    videoId,
    title,
    actualStartTime,
    concurrentViewers,
    chatters:
      rankedUsers.length,
    users:
      rankedUsers,
    recentMessages,
    mvpOfTheDay,
    updatedAt:
      new Date().toISOString()
  };
}
/* =========================================================
   DASHBOARD HTML
========================================================= */

const DASHBOARD_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta
  name="viewport"
  content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no"
/>
<title>
Top Chat Analytics
</title>
<style>
* {
  box-sizing: border-box;
}
html,
body {
  margin: 0;
  padding: 0;
  background: #08090d;
  color: #f5f7fb;
  font-family:
    Inter,
    -apple-system,
    BlinkMacSystemFont,
    "SF Pro Display",
    "Segoe UI",
    sans-serif;
}
body {
  min-height: 100vh;
  overflow-x: hidden;
}
body::before {
  content: "";
  position: fixed;
  inset: -30%;
  pointer-events: none;
  background:
    radial-gradient(
      circle at 20% 10%,
      rgba(111, 76, 255, .14),
      transparent 30%
    ),
    radial-gradient(
      circle at 85% 20%,
      rgba(55, 130, 255, .10),
      transparent 28%
    ),
    radial-gradient(
      circle at 50% 100%,
      rgba(140, 60, 255, .07),
      transparent 35%
    );
  z-index: 0;
}
.app {
  position: relative;
  z-index: 1;
  width:
    min(
      1120px,
      calc(100% - 28px)
    );
  margin: 0 auto;
  padding:
    26px 0 50px;
}
/* HEADER */
.header {
  display: flex;
  align-items: flex-end;
  justify-content:
    space-between;
  gap: 20px;
  margin-bottom: 22px;
}
.brand {
  min-width: 0;
}
.eyebrow {
  font-size: 11px;
  letter-spacing: 2.4px;
  text-transform:
    uppercase;
  color: #777d8e;
  font-weight: 700;
  margin-bottom: 8px;
}
.title {
  font-size:
    clamp(
      25px,
      5vw,
      40px
    );
  line-height: 1;
  font-weight: 800;
  letter-spacing: -.8px;
  margin: 0;
}
.subtitle {
  margin-top: 9px;
  color: #8d93a4;
  font-size: 13px;
}
.created-by {
  margin-top: 7px;
  color: #8b7cff;
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 1.4px;
  text-transform:
    lowercase;
}
.live-badge {
  flex-shrink: 0;
  display: inline-flex;
  align-items: center;
  gap: 7px;
  padding:
    8px 12px;
  border:
    1px solid
    rgba(
      255,
      255,
      255,
      .08
    );
  border-radius: 999px;
  background:
    rgba(
      255,
      255,
      255,
      .035
    );
  color: #9ca3b5;
  font-size: 11px;
  font-weight: 700;
  letter-spacing: .7px;
  text-transform:
    uppercase;
}
.live-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: #555;
}
.live-badge.live
.live-dot {
  background:
    #ff3f69;
  box-shadow:
    0 0 12px
    rgba(
      255,
      63,
      105,
      .75
    );
}
.live-badge.live {
  color: #f2f4f8;
}
/* STATS */
.stats {
  display: grid;
  grid-template-columns:
    repeat(
      3,
      minmax(0,1fr)
    );
  gap: 12px;
  margin-bottom: 16px;
}
.stat {
  min-height: 92px;
  padding: 17px;
  border-radius: 18px;
  border:
    1px solid
    rgba(
      255,
      255,
      255,
      .07
    );
  background:
    linear-gradient(
      145deg,
      rgba(
        255,
        255,
        255,
        .055
      ),
      rgba(
        255,
        255,
        255,
        .018
      )
    );
  backdrop-filter:
    blur(18px);
  box-shadow:
    inset
    0 1px 0
    rgba(
      255,
      255,
      255,
      .035
    ),
    0 16px 45px
    rgba(
      0,
      0,
      0,
      .18
    );
}
.stat-label {
  color: #777e8f;
  text-transform:
    uppercase;
  letter-spacing: 1.3px;
  font-size: 9px;
  font-weight: 800;
}
.stat-value {
  margin-top: 9px;
  font-size:
    clamp(
      21px,
      4vw,
      28px
    );
  font-weight: 800;
  letter-spacing: -.4px;
}
.stat-small {
  margin-top: 4px;
  color: #777e8f;
  font-size: 10px;
}
/* STREAM */
.stream-card {
  margin-bottom: 18px;
  padding:
    17px 18px;
  border-radius: 18px;
  border:
    1px solid
    rgba(
      255,
      255,
      255,
      .065
    );
  background:
    rgba(
      255,
      255,
      255,
      .025
    );
}
.stream-label {
  color: #666d7d;
  font-size: 9px;
  text-transform:
    uppercase;
  letter-spacing: 1.4px;
  font-weight: 800;
}
.stream-title {
  margin-top: 7px;
  font-size: 14px;
  line-height: 1.45;
  color: #dfe2e9;
  font-weight: 650;
}
/* BOARD */
.board {
  border-radius: 22px;
  border:
    1px solid
    rgba(
      255,
      255,
      255,
      .07
    );
  background:
    linear-gradient(
      145deg,
      rgba(
        255,
        255,
        255,
        .04
      ),
      rgba(
        255,
        255,
        255,
        .015
      )
    );
  overflow: hidden;
  box-shadow:
    0 25px 70px
    rgba(
      0,
      0,
      0,
      .28
    ),
    inset
    0 1px 0
    rgba(
      255,
      255,
      255,
      .025
    );
}
.board-head {
  padding:
    17px 18px;
  border-bottom:
    1px solid
    rgba(
      255,
      255,
      255,
      .055
    );
  display: flex;
  align-items:
    center;
  justify-content:
    space-between;
  gap: 12px;
}
.board-title {
  font-size: 14px;
  font-weight: 800;
}
.board-meta {
  color: #6e7585;
  font-size: 10px;
}
.user-list {
  width: 100%;
}
/* USER */
.user-row {
  position: relative;
  display: grid;
  grid-template-columns:
    44px
    42px
    minmax(0,1fr)
    auto;
  align-items:
    center;
  gap: 11px;
  min-height: 74px;
  padding:
    10px 17px;
  border-bottom:
    1px solid
    rgba(
      255,
      255,
      255,
      .035
    );
  background:
    rgba(
      255,
      255,
      255,
      .008
    );
  transition:
    background .18s ease,
    transform .18s ease;
}
.user-row:last-child {
  border-bottom: 0;
}
.user-row:hover {
  background:
    rgba(
      255,
      255,
      255,
      .035
    );
}
/* TOP 8 */
.user-row.top8 {
  background:
    linear-gradient(
      90deg,
      rgba(
        128,
        82,
        255,
        .17
      ),
      rgba(
        92,
        64,
        180,
        .075
      ),
      rgba(
        255,
        255,
        255,
        .012
      )
    );
  box-shadow:
    inset
    3px 0 0
    rgba(
      151,
      106,
      255,
      .8
    );
}
/* TOP 8 MOD */
.user-row.top8.mod {
  background:
    linear-gradient(
      90deg,
      rgba(
        220,
        166,
        60,
        .22
      ),
      rgba(
        171,
        116,
        32,
        .08
      ),
      rgba(
        255,
        255,
        255,
        .012
      )
    );
  box-shadow:
    inset
    3px 0 0
    rgba(
      239,
      190,
      83,
      .95
    );
}
/* MOD OUTSIDE TOP 8 */
.user-row.mod:not(.top8) {
  background:
    linear-gradient(
      90deg,
      rgba(
        61,
        128,
        255,
        .16
      ),
      rgba(
        54,
        92,
        180,
        .065
      ),
      rgba(
        255,
        255,
        255,
        .008
      )
    );
  box-shadow:
    inset
    3px 0 0
    rgba(
      72,
      137,
      255,
      .85
    );
}
/* RANK */
.rank {
  width: 40px;
  text-align: center;
  color: #777e8d;
  font-size: 13px;
  font-weight: 800;
}
.top8 .rank {
  color: #bca6ff;
}
.top8.mod .rank {
  color: #f1c86a;
}
.mod:not(.top8) .rank {
  color: #79a9ff;
}
/* AVATAR */
.avatar-wrap {
  position: relative;
  width: 42px;
  height: 42px;
}
.avatar {
  width: 42px;
  height: 42px;
  border-radius: 13px;
  object-fit: cover;
  display: block;
  background: #151821;
  border:
    1px solid
    rgba(
      255,
      255,
      255,
      .08
    );
}
.mod-icon {
  position: absolute;
  right: -6px;
  bottom: -5px;
  width: 19px;
  height: 19px;
  display: flex;
  align-items:
    center;
  justify-content:
    center;
  border-radius: 6px;
  background: #397de8;
  border:
    2px solid
    #08090d;
  color: #fff;
  font-size: 8px;
  font-weight: 900;
  letter-spacing: -.3px;
  box-shadow:
    0 3px 12px
    rgba(
      40,
      105,
      220,
      .35
    );
}
.top8.mod .mod-icon {
  background: #d7a53c;
  color: #17120a;
  box-shadow:
    0 3px 14px
    rgba(
      220,
      165,
      55,
      .38
    );
}
/* USER INFO */
.user-info {
  min-width: 0;
}
.username {
  display: flex;
  align-items:
    center;
  gap: 7px;
  min-width: 0;
  color: #edf0f6;
  font-size: 13px;
  font-weight: 750;
}
.username-text {
  min-width: 0;
  overflow: hidden;
  text-overflow:
    ellipsis;
  white-space:
    nowrap;
}
.top8 .username {
  color: #fff;
}
.mod .username {
  color: #f3f5fa;
}
.given-by {
  margin-top: 4px;
  color: #6e7584;
  font-size: 9px;
  white-space:
    nowrap;
  overflow: hidden;
  text-overflow:
    ellipsis;
}
.top8.mod .given-by {
  color: #bd9a55;
}
.mod:not(.top8) .given-by {
  color: #7098d8;
}
.gave-to {
  color: #f5cf68 !important;
  font-size: 9px;
}
/* CHAT */
.chat-count {
  text-align: right;
  min-width: 70px;
}
.chat-number {
  color: #c8ccd5;
  font-size: 14px;
  font-weight: 800;
}
.top8 .chat-number {
  color: #c8b7ff;
}
.top8.mod .chat-number {
  color: #f1ca72;
}
.mod:not(.top8) .chat-number {
  color: #80adff;
}

.chat-label {
  margin-top: 3px;
  color: #626978;
  font-size: 8px;
  text-transform:
    uppercase;
  letter-spacing: 1px;
}
/* EMPTY */
.empty {
  padding: 55px 20px;
  text-align: center;
  color: #626978;
  font-size: 12px;
}
/* FOOTER */
.footer {
  padding-top: 14px;
  text-align: center;
  color: #505766;
  font-size: 9px;
  letter-spacing: .4px;
}
/* MOBILE */
@media (max-width:650px) {
  .app {
    width:
      min(
        100% - 18px,
        1120px
      );
    padding-top: 18px;
  }
  .header {
    align-items:
      flex-start;
  }
  .title {
    font-size: 27px;
  }
  .subtitle {
    font-size: 11px;
  }
  .stats {
    gap: 8px;
  }
  .stat {
    min-height: 82px;
    padding: 13px;
    border-radius: 15px;
  }
  .stat-value {
    font-size: 19px;
  }
  .user-row {
    grid-template-columns:
      34px
      38px
      minmax(0,1fr)
      auto;
    gap: 8px;
    min-height: 68px;
    padding:
      9px 10px;
  }
  .rank {
    width: 34px;
    font-size: 11px;
  }
  .avatar-wrap,
  .avatar {
    width: 38px;
    height: 38px;
  }
  .username {
    font-size: 12px;
  }
  .chat-count {
    min-width: 45px;
  }
  .chat-number {
    font-size: 12px;
  }
  
.chat-label {
    font-size: 7px;
  }
  .given-by {
    font-size: 8px;
  }
  .live-badge {
    padding:
      7px 9px;
    font-size: 9px;
  }
}
@media (max-width:390px) {
  .stats {
    grid-template-columns:
      1fr 1fr 1fr;
  }
  .stat-small {
    display: none;
  }
  .stat-value {
    font-size: 17px;
  }
  .user-row {
    grid-template-columns:
      30px
      36px
      minmax(0,1fr)
      auto;
  }
  .rank {
    width: 30px;
  }
  .avatar-wrap,
  .avatar {
    width: 36px;
    height: 36px;
  }
}

.search-tools{display:flex;gap:10px;flex-wrap:wrap;margin:18px 0}
.search-tools input{flex:1;min-width:180px;background:#111522;border:1px solid #292d40;color:#fff;border-radius:14px;padding:13px 15px;font-size:14px;outline:none}
.search-tools input:focus{border-color:#8b6cff}
.board-tabs{display:flex;gap:7px;flex-wrap:nowrap;overflow-x:auto;overflow-y:hidden;white-space:nowrap;scrollbar-width:none;-webkit-overflow-scrolling:touch}.board-tabs::-webkit-scrollbar{display:none}.board-tabs button{flex:0 0 auto}
.board-tabs button{background:#151827;color:#aeb4c8;border:1px solid #292d40;border-radius:999px;padding:9px 13px;font-size:12px;cursor:pointer}
.board-tabs button.active{background:linear-gradient(120deg,#6044c8,#2764ba);color:#fff;border-color:transparent}
.user-row{cursor:pointer;transition:transform .18s ease,background .18s ease}
.user-row:hover{transform:translateY(-2px)}
.profile-modal{position:fixed;inset:0;background:radial-gradient(circle at 18% 15%,rgba(115,75,255,.18),transparent 35%),radial-gradient(circle at 85% 80%,rgba(235,70,220,.13),transparent 38%),rgba(3,4,12,.82);backdrop-filter:blur(18px);-webkit-backdrop-filter:blur(18px);display:none;align-items:center;justify-content:center;padding:14px;z-index:20;overflow-y:auto}
.profile-modal.open{display:flex}
.profile-card{position:relative;isolation:isolate;overflow:hidden;width:min(620px,100%);max-height:min(92vh,900px);overflow-y:auto;background:linear-gradient(145deg,rgba(20,22,48,.94),rgba(9,12,29,.96) 58%,rgba(24,13,43,.94));border:1px solid rgba(173,130,255,.58);border-radius:30px;padding:24px;box-shadow:0 0 0 1px rgba(255,255,255,.045) inset,0 28px 100px rgba(0,0,0,.68),0 0 48px rgba(126,77,255,.22),0 0 70px rgba(231,70,218,.12)}
.profile-card:before{content:"";position:absolute;inset:0;z-index:-1;pointer-events:none;background:radial-gradient(ellipse at 92% 0%,rgba(150,83,255,.28),transparent 34%),radial-gradient(ellipse at 0% 100%,rgba(194,75,255,.19),transparent 34%);}
.profile-head{display:flex;align-items:center;gap:17px;margin:22px 0 24px;min-width:0}
.profile-avatar-wrap{position:relative;flex:0 0 88px;width:88px;height:88px}
.profile-head img{width:88px;height:88px;border-radius:50%;object-fit:cover;border:3px solid transparent;background:linear-gradient(#11152a,#11152a) padding-box,linear-gradient(135deg,#8b6cff,#f06be7,#5b8cff) border-box;box-shadow:0 0 20px rgba(166,103,255,.45)}
.profile-crown{position:absolute;top:-15px;left:8px;width:30px;height:30px;color:#ffd45e;filter:drop-shadow(0 0 8px rgba(255,194,55,.7))}
.profile-identity{min-width:0;flex:1}.profile-identity strong{display:block;font-size:clamp(20px,5vw,29px);font-weight:850;letter-spacing:-.5px;overflow-wrap:anywhere;color:#fff;text-shadow:0 2px 18px rgba(150,105,255,.18)}
.profile-rank-line{color:#aeb4d0;font-size:14px;margin-top:5px}.profile-role{display:inline-flex;align-items:center;gap:7px;margin-top:10px;padding:6px 12px;border-radius:999px;border:1px solid rgba(167,111,255,.55);background:linear-gradient(100deg,rgba(108,66,220,.28),rgba(56,91,190,.17));color:#e5d8ff;font-size:12px;font-weight:750}
.profile-role svg{width:15px;height:15px}
.profile-close{position:absolute;right:20px;top:20px;display:inline-flex;align-items:center;gap:8px;background:rgba(37,40,66,.78);border:1px solid rgba(165,135,255,.38);color:#fff;border-radius:999px;padding:10px 15px;font-weight:700;cursor:pointer;backdrop-filter:blur(10px)}.profile-close svg{width:15px;height:15px}
.profile-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:11px}
.profile-stat{position:relative;display:flex;align-items:center;gap:13px;min-width:0;min-height:88px;padding:15px;border-radius:21px;border:1px solid rgba(167,122,255,.42);background:linear-gradient(135deg,rgba(255,255,255,.085),rgba(110,85,190,.075) 55%,rgba(24,26,55,.72));box-shadow:0 8px 24px rgba(0,0,0,.18),0 0 18px rgba(144,91,255,.08) inset;overflow:hidden}
.profile-stat:after{content:"";position:absolute;right:-20px;bottom:-34px;width:100px;height:70px;border-radius:50%;background:rgba(175,87,255,.13);filter:blur(22px);pointer-events:none}
.profile-stat-icon{flex:0 0 40px;width:40px;height:40px;display:grid;place-items:center;color:#d78aff;filter:drop-shadow(0 0 8px rgba(204,116,255,.42))}.profile-stat-icon svg{width:31px;height:31px;stroke:currentColor;fill:none;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
.profile-stat-copy{min-width:0}.profile-stat small{display:block;color:#c1c4dc;font-size:12px;margin-bottom:4px;text-transform:capitalize}.profile-stat strong{font-size:25px;line-height:1.05;color:#fff;font-weight:850;font-variant-numeric:tabular-nums}
.profile-section{margin-top:17px;border:1px solid rgba(164,119,255,.35);border-radius:22px;background:linear-gradient(135deg,rgba(255,255,255,.065),rgba(80,65,140,.12));overflow:hidden}
.profile-section-head{display:flex;align-items:center;gap:10px;padding:15px 17px;color:#fff;font-weight:800;font-size:15px}.profile-section-head svg{width:23px;height:23px;color:#ffc64c;filter:drop-shadow(0 0 7px rgba(255,190,50,.35))}.profile-empty{margin-left:auto;font-size:11px;font-weight:600;color:#d9c9ff;border:1px solid rgba(167,119,255,.38);background:rgba(130,83,220,.16);padding:5px 9px;border-radius:999px}
.profile-detail-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));border-top:1px solid rgba(164,119,255,.25);padding:14px 8px}.profile-detail{display:flex;align-items:center;gap:9px;padding:7px 10px;min-width:0}.profile-detail+.profile-detail{border-left:1px solid rgba(164,119,255,.28)}.profile-detail svg{flex:0 0 28px;width:28px;height:28px;stroke:currentColor;fill:none;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}.profile-detail span{display:block;color:#c1c4dc;font-size:11px;white-space:nowrap}.profile-detail strong{display:block;color:#fff;font-size:16px;margin-top:3px}
.profile-footer-grid{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-top:16px}.profile-footer-item{display:flex;align-items:center;gap:12px;min-width:0;padding:10px 8px;color:#c5c7dd}.profile-footer-item svg{flex:0 0 32px;width:32px;height:32px;stroke:#b99aff;fill:none;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round;filter:drop-shadow(0 0 7px rgba(172,120,255,.35))}.profile-footer-item small{display:block;font-size:11px}.profile-footer-item strong{display:block;color:#fff;font-size:14px;margin-top:3px}
.profile-vip-crown{display:none;position:absolute;right:-5px;bottom:-4px;width:28px;height:28px;place-items:center;border-radius:50%;border:2px solid #17152a;background:linear-gradient(145deg,#ffe9a1,#d99b2d);color:#51330a;font-size:17px;font-weight:900;box-shadow:0 3px 12px rgba(255,190,65,.4)}
.profile-identity{display:flex;flex-direction:column;align-items:flex-start;min-width:0}
.profile-identity strong.profile-name-colored{color:#ffd978;text-shadow:0 0 16px rgba(255,196,83,.28)}
.profile-meta-line{display:flex;align-items:center;flex-wrap:wrap;gap:7px;margin-top:7px;min-width:0}.profile-meta-line .profile-rank-line{margin-top:0;white-space:nowrap}.profile-meta-line .profile-role{margin-top:0;padding:5px 9px}.profile-meta-line .profile-shop-badges{margin-top:0;display:none;align-items:center;gap:5px;width:auto}.profile-meta-line .profile-shop-badges:not(:empty){display:flex}
.profile-shop-badge{display:inline-flex;align-items:center;gap:4px;max-width:100%;padding:5px 8px;border-radius:999px;font-size:9px;line-height:1.1;font-weight:850;letter-spacing:.45px;white-space:nowrap;border:1px solid rgba(255,255,255,.13);background:rgba(255,255,255,.055);color:#dce0f3}
.profile-vip-badge{color:#ffe5a0;border-color:rgba(255,205,104,.42);background:rgba(255,194,74,.11)}
.profile-title-badge{color:#e8d5ff;border-color:rgba(190,139,255,.38);background:rgba(150,91,225,.13)}
.profile-color-badge{color:#ffdf8c;border-color:rgba(255,205,104,.32);background:rgba(255,194,74,.075)}
.profile-highlight-badge{color:#d9d1ff;border-color:rgba(163,137,255,.38);background:rgba(129,101,255,.12)}
.profile-card.profile-shop-highlighted{border-color:rgba(255,205,112,.68);box-shadow:0 0 0 1px rgba(255,255,255,.045) inset,0 28px 100px rgba(0,0,0,.68),0 0 38px rgba(255,191,78,.16),0 0 64px rgba(126,77,255,.16)}
.profile-card.profile-shop-highlighted:before{background:radial-gradient(ellipse at 92% 0%,rgba(255,195,88,.17),transparent 34%),radial-gradient(ellipse at 0% 100%,rgba(194,75,255,.16),transparent 34%)}
@media(max-width:430px){.profile-card{padding:18px;border-radius:25px}.profile-head{gap:12px;margin-top:40px}.profile-avatar-wrap,.profile-head img{width:72px;height:72px}.profile-avatar-wrap{flex-basis:72px}.profile-stat{padding:12px 10px;gap:9px;min-height:78px;border-radius:17px}.profile-stat-icon{flex-basis:30px;width:30px;height:30px}.profile-stat-icon svg{width:25px;height:25px}.profile-stat strong{font-size:22px}.profile-detail-grid{padding:10px 3px}.profile-detail{gap:6px;padding:6px}.profile-detail svg{width:23px;height:23px;flex-basis:23px}.profile-detail span{font-size:10px}.profile-detail strong{font-size:14px}.profile-footer-grid{gap:4px}.profile-footer-item{gap:7px;padding:8px 2px}.profile-footer-item svg{width:25px;height:25px;flex-basis:25px}}


/* PODIUM + ADMIN CONTROLS */
.podium-section{margin:18px 0 20px;padding:18px;border:1px solid rgba(255,255,255,.075);border-radius:20px;background:linear-gradient(145deg,rgba(130,90,255,.10),rgba(50,110,255,.045))}
.podium-heading{font-size:12px;font-weight:800;letter-spacing:1.5px;text-transform:uppercase;color:#aab2c7;margin-bottom:14px}
.podium-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px;align-items:end}
.podium-card{min-width:0;position:relative;isolation:isolate;overflow:hidden;text-align:center;padding:8px 4px 9px;border:1px solid rgba(255,255,255,.13);border-radius:13px;background:rgba(15,17,30,.72);cursor:pointer;transition:transform .2s,border-color .2s;box-shadow:0 7px 18px rgba(0,0,0,.22)}
.podium-card .podium-bg{position:absolute;inset:0;width:100%;height:100%;object-fit:cover;filter:blur(7px) saturate(1.12);opacity:.78;z-index:0;pointer-events:none;transform:scale(1.10)}
.podium-card .podium-glass{position:absolute;inset:0;background:linear-gradient(160deg,rgba(12,14,27,.12),rgba(10,12,24,.40));z-index:1;pointer-events:none}
.podium-card > :not(.podium-bg):not(.podium-glass){position:relative;z-index:2}
.podium-card.first{border-color:rgba(233,198,109,.62);background:rgba(30,24,31,.42);box-shadow:0 7px 22px rgba(233,198,109,.12)}
.podium-card.second{border-color:rgba(205,216,230,.38)}
.podium-card.third{border-color:rgba(190,125,82,.42)}
.podium-card .podium-avatar{width:38px;height:38px;border-radius:50%;object-fit:cover;border:2px solid rgba(255,255,255,.72);box-shadow:0 3px 12px rgba(0,0,0,.28)}
.podium-card.first .podium-avatar{width:43px;height:43px}
.podium-grid{gap:7px}
.podium-card .podium-rank{font-size:10px;margin-bottom:5px}
.podium-card .podium-name{font-size:11px;margin:6px auto 3px}
.podium-card .podium-points{font-size:16px;line-height:1.15}
.podium-card .podium-label{font-size:8px;letter-spacing:.8px}
.podium-card:hover{transform:translateY(-3px);border-color:rgba(155,125,255,.55)}
.podium-card.first{order:2;transform:translateY(-8px);background:linear-gradient(160deg,rgba(255,203,92,.19),rgba(255,255,255,.035));border-color:rgba(233,198,109,.42)}
.podium-card.second{order:1;background:linear-gradient(160deg,rgba(205,216,230,.15),rgba(255,255,255,.035));border-color:rgba(205,216,230,.34)}
.podium-card.third{order:3;background:linear-gradient(160deg,rgba(190,125,82,.16),rgba(255,255,255,.035));border-color:rgba(190,125,82,.36)}
.podium-card.second img{border-color:#cdd8e6}.podium-card.third img{border-color:#be7d52}
.podium-card.second .podium-rank{color:#cdd8e6}.podium-card.third .podium-rank{color:#d69a70}
.podium-card img{width:48px;height:48px;border-radius:50%;object-fit:cover;border:2px solid rgba(255,255,255,.16)}
.podium-card.first img{width:58px;height:58px;border-color:#e9c66d}
.podium-rank{font-size:11px;color:#b9a5ff;font-weight:800;margin-bottom:8px}
.podium-name{display:block;margin:8px auto 4px;font-size:12px;font-weight:800;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.podium-points{font-size:18px;font-weight:900}.podium-label{font-size:9px;color:#8d95aa;text-transform:uppercase;letter-spacing:1px}
.admin-tools{margin:12px 0 18px}
.admin-toggle,.admin-actions button{border:1px solid rgba(150,125,255,.25);border-radius:12px;padding:10px 14px;color:#e9e8ff;background:rgba(125,95,255,.12);font-weight:700}
.admin-panel{display:none;margin-top:10px;padding:14px;border:1px solid rgba(255,255,255,.08);border-radius:16px;background:rgba(20,23,34,.88);gap:9px}
.admin-panel.open{display:grid}
.admin-panel input{width:100%;min-width:0;border:1px solid rgba(255,255,255,.10);border-radius:10px;background:#10131d;color:#fff;padding:11px}
.admin-actions{display:flex;gap:8px;flex-wrap:wrap}
.admin-status{font-size:12px;color:#aeb7ca;min-height:16px}
.user-row{cursor:pointer}
.user-row.top8{border-color:rgba(137,111,255,.22)}
.profile-stat{min-width:0}
.profile-game-stats{grid-column:1/-1;color:#aeb7ca;font-size:12px;line-height:1.7}
.load-more-rows{display:block;width:100%;margin:8px 0 2px;padding:10px;border:1px solid rgba(137,160,255,.2);border-radius:10px;background:rgba(28,38,78,.72);color:#dce7ff;font:inherit;font-size:12px;font-weight:750;cursor:pointer}
@media(max-width:520px){.user-row{backdrop-filter:none!important;-webkit-backdrop-filter:none!important;filter:none!important;content-visibility:auto;contain-intrinsic-size:76px}.user-row.row-offscreen,.user-row.row-offscreen *{animation-play-state:paused!important}.podium-card .podium-bg{clip-path:inset(0 round 12px)}}
@media(max-width:520px){.podium-grid{gap:6px}.podium-card{padding:11px 5px}.podium-card img{width:40px;height:40px}.podium-card.first img{width:50px;height:50px}.podium-name{font-size:10px}.podium-points{font-size:15px}}

/* PREMIUM COMMUNITY REDESIGN */
:root{color-scheme:dark}body{background:#070811;background-image:radial-gradient(ellipse at 12% 0%,rgba(111,75,255,.20),transparent 34%),radial-gradient(ellipse at 92% 12%,rgba(40,116,255,.13),transparent 30%)}
.app{width:min(1160px,calc(100% - 30px));padding:30px 0 54px}.header{align-items:center;margin-bottom:15px}.eyebrow{color:#9b8cff;letter-spacing:3px}.title{font-size:clamp(34px,6vw,52px);letter-spacing:-1.8px;background:linear-gradient(100deg,#fff 20%,#c9c1ff 65%,#8e9dff);-webkit-background-clip:text;background-clip:text;color:transparent}.subtitle{color:#9298ad}.created-by{letter-spacing:2px}.live-badge{border-color:rgba(146,128,255,.25);background:rgba(111,82,255,.10)}
.mini-live-strip{display:flex;align-items:center;gap:10px;flex-wrap:wrap;padding:10px 14px;margin:0 0 15px;border:1px solid rgba(160,151,255,.13);border-radius:14px;background:rgba(255,255,255,.025);color:#858ba1;font-size:10px;letter-spacing:.2px}.mini-live-strip b{color:#e7e8f6;font-size:11px}.mini-live-dot{width:6px;height:6px;border-radius:50%;background:#ff527a;box-shadow:0 0 10px #ff527a}.mini-divider{height:13px;width:1px;background:rgba(255,255,255,.12)}.mini-live-strip .stat-chip-icon{white-space:nowrap;flex:0 0 auto}.mini-live-strip .mini-divider{flex:0 0 1px}.mini-stream-title{flex:1 0 100%;max-width:100%;margin-left:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:#737b91}
.mvp-card{display:flex!important;visibility:visible!important;opacity:1!important;position:relative;z-index:1;box-sizing:border-box;width:100%;align-items:center;gap:12px;margin:0 0 16px;padding:13px 16px;border:1px solid rgba(245,190,82,.24);border-radius:16px;background:linear-gradient(105deg,rgba(245,190,82,.10),rgba(139,92,246,.08),rgba(14,15,29,.7));box-shadow:0 10px 30px rgba(0,0,0,.16)}.mvp-kicker{flex:0 0 auto;color:#f4cf7b;font-size:10px;font-weight:900;letter-spacing:1.1px;text-transform:uppercase}.mvp-content{display:flex;align-items:center;gap:9px;min-width:0;color:#e8e7f5;font-size:12px;font-weight:800}.mvp-content img{width:30px;height:30px;border-radius:50%;object-fit:cover;border:1px solid rgba(245,190,82,.55)}.mvp-count{color:#f4cf7b;font-size:10px;font-weight:700}.mvp-empty{color:#858ba1;font-size:10px;font-weight:500}
.podium-section,.board{border:1px solid rgba(160,151,255,.12);border-radius:22px;background:rgba(14,15,29,.72);padding:18px;box-shadow:0 18px 55px rgba(0,0,0,.22);backdrop-filter:blur(18px)}.podium-heading,.board-title{letter-spacing:.3px}.search-tools{margin-top:18px}.search-tools input{border-radius:14px!important;background:rgba(255,255,255,.04)!important;border:1px solid rgba(255,255,255,.09)!important}.board-tabs{display:flex;flex-wrap:nowrap;overflow-x:auto;overflow-y:hidden;scrollbar-width:none}.board-tabs::-webkit-scrollbar{display:none}.board-tabs button{flex:0 0 auto;border-radius:999px!important;white-space:nowrap}.user-row{border-radius:14px!important;border:1px solid rgba(255,255,255,.045);margin:6px 0;background:rgba(255,255,255,.018);transition:transform .18s,border-color .18s}.user-row:hover{transform:translateY(-2px);border-color:rgba(145,123,255,.35)}.user-row.top8{background:linear-gradient(100deg,rgba(112,86,255,.12),rgba(255,255,255,.018))}.profile-card{border:1px solid rgba(162,145,255,.25)!important;border-radius:24px!important;background:linear-gradient(145deg,#191832,#0c1020)!important;box-shadow:0 30px 90px rgba(0,0,0,.6)!important}.footer{color:#626a80}
/* RESTORE STREAM HIGHLIGHTS ABOVE ALL CHATTERS + COMPACT SIZING */
#leaderboard{margin:0 0 16px;padding:12px 14px}
#leaderboard .board-head{padding:3px 2px 9px}
#leaderboard .search-tools{margin:0 0 10px;justify-content:flex-start}
#leaderboard .search-tools input{flex:0 1 190px;width:190px;max-width:100%;min-width:0;height:36px;padding:8px 11px;font-size:12px;border-radius:10px!important}
#leaderboard .board-tabs{margin:0 0 8px}
.mini-live-strip{padding:8px 12px;margin-bottom:12px;font-size:9px;gap:8px}
.mini-live-strip b{font-size:10px}
.podium-section{margin:14px 0 14px;padding:14px}
.podium-heading{margin-bottom:10px}
.podium-grid{gap:8px}
.podium-card{padding:11px 6px}
.podium-card img{width:42px;height:42px}
.podium-card.first img{width:50px;height:50px}
.podium-card.first{transform:translateY(-5px)}
.podium-name{font-size:11px;margin:7px auto 3px}
.podium-points{font-size:16px}
.podium-label{font-size:8px}
.mvp-card{gap:9px;margin-bottom:12px;padding:10px 13px}
.mvp-kicker{font-size:9px;letter-spacing:1px}

@media(max-width:700px){.app{width:calc(100% - 22px);padding-top:20px}.board-tabs{gap:6px}.board-tabs button{padding:8px 10px;font-size:11px}.mini-live-strip{gap:7px;padding:9px 10px}.mini-stream-title{max-width:100%;width:100%;margin-left:0}}

/* LIVE PULSE ANIMATION */
@keyframes liveRadarPulse {
  0% { box-shadow: 0 0 0 0 rgba(255, 63, 105, 0.75); transform: scale(0.95); }
  70% { box-shadow: 0 0 0 9px rgba(255, 63, 105, 0); transform: scale(1.08); }
  100% { box-shadow: 0 0 0 0 rgba(255, 63, 105, 0); transform: scale(0.95); }
}
.live-badge.live .live-dot, .mini-live-strip.is-live .mini-live-dot {
  animation: liveRadarPulse 1.8s infinite ease-out;
}
.live-badge.live {
  border-color: rgba(255, 63, 105, 0.45);
  background: rgba(255, 63, 105, 0.12);
  box-shadow: 0 0 20px rgba(255, 63, 105, 0.18);
}

/* COMPACT FLOATING STATS WITH SVG ICONS */
.mini-live-strip {
  position: sticky;
  top: 10px;
  z-index: 15;
  backdrop-filter: blur(20px);
  -webkit-backdrop-filter: blur(20px);
  background: rgba(15, 17, 32, 0.78);
  border: 1px solid rgba(160, 151, 255, 0.22);
  box-shadow: 0 10px 30px rgba(0, 0, 0, 0.38), inset 0 1px 0 rgba(255, 255, 255, 0.06);
}
.stat-chip-icon {
  display: inline-flex;
  align-items: center;
  gap: 5px;
}
.stat-chip-icon svg {
  width: 13px;
  height: 13px;
  stroke: #9b8cff;
  flex-shrink: 0;
}

/* LIVE ACTIVITY FLOATING GLASS POPUPS */
#chatTickerWrap { display:none !important; }
#liveActivityOverlay { position:fixed; inset:0; z-index:999; pointer-events:none; overflow:hidden; }
.live-activity-popup { position:absolute; display:flex; align-items:center; gap:7px; width:max-content; max-width:calc(100vw - 24px); padding:8px 13px; border-radius:999px; border:1px solid rgba(190,180,255,.38); background:rgba(23,25,43,.38); box-shadow:0 8px 28px rgba(0,0,0,.20),inset 0 1px 0 rgba(255,255,255,.20); color:#f8f7ff; opacity:0; white-space:nowrap; overflow:hidden; backdrop-filter:blur(18px) saturate(145%); -webkit-backdrop-filter:blur(18px) saturate(145%); will-change:transform,opacity,filter; }
.live-activity-popup.enter-left { animation:livePopupFromLeft 1.35s cubic-bezier(.18,.72,.22,1) forwards; }
.live-activity-popup.enter-right { animation:livePopupFromRight 1.35s cubic-bezier(.18,.72,.22,1) forwards; }
.live-activity-popup.enter-top { animation:livePopupFromTop 1.35s cubic-bezier(.18,.72,.22,1) forwards; }
.live-activity-popup.enter-bottom { animation:livePopupFromBottom 1.35s cubic-bezier(.18,.72,.22,1) forwards; }
.live-activity-popup.leaving { animation:livePopupOut 1.15s ease-in forwards; }
.live-activity-avatar { width:22px;height:22px;flex:0 0 22px;border-radius:50%;object-fit:cover;background:rgba(255,255,255,.12); }
.live-activity-user { color:#d6ccff;font-size:11px;font-weight:850;flex:0 0 auto; }
.live-activity-message { color:#fff;font-size:12px;font-weight:600;line-height:1.2;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0; }
@keyframes livePopupFromLeft { from { opacity:0;filter:blur(12px);transform:translate3d(-48px,0,0) scale(.97); } to { opacity:1;filter:blur(0);transform:translate3d(0,0,0) scale(1); } }
@keyframes livePopupFromRight { from { opacity:0;filter:blur(12px);transform:translate3d(48px,0,0) scale(.97); } to { opacity:1;filter:blur(0);transform:translate3d(0,0,0) scale(1); } }
@keyframes livePopupFromTop { from { opacity:0;filter:blur(12px);transform:translate3d(0,-42px,0) scale(.97); } to { opacity:1;filter:blur(0);transform:translate3d(0,0,0) scale(1); } }
@keyframes livePopupFromBottom { from { opacity:0;filter:blur(12px);transform:translate3d(0,42px,0) scale(.97); } to { opacity:1;filter:blur(0);transform:translate3d(0,0,0) scale(1); } }
@keyframes livePopupOut { to { opacity:0;filter:blur(18px);transform:scale(.92); } }
@media(max-width:520px) { .live-activity-popup { max-width:calc(100vw - 20px);padding:7px 11px; } .live-activity-message {font-size:11px;} }
@media(prefers-reduced-motion:reduce) { .live-activity-popup,.live-activity-popup.leaving { animation:none;opacity:1;filter:none; } }
/* 3D / GLASSMORPHISM PODIUM + CROWN & ANIMATED GLOW */
.podium-grid {
  perspective: 900px;
}
.podium-card {
  position: relative;
  backdrop-filter: blur(20px);
  -webkit-backdrop-filter: blur(20px);
  transform-style: preserve-3d;
  box-shadow: 0 14px 34px rgba(0, 0, 0, 0.35), inset 0 1px 0 rgba(255, 255, 255, 0.14);
  transition: transform 0.28s cubic-bezier(0.22, 1, 0.36, 1), box-shadow 0.28s ease, border-color 0.28s ease;
}
.podium-card:hover {
  transform: translateY(-6px) rotateX(4deg);
}
@keyframes crownFloat {
  0%, 100% { transform: translateX(-50%) translateY(0px) rotate(-3deg); }
  50% { transform: translateX(-50%) translateY(-4px) rotate(3deg); }
}
@keyframes goldAuraPulse {
  0%, 100% {
    box-shadow: 0 16px 40px rgba(245, 185, 66, 0.24), 0 0 18px rgba(255, 203, 92, 0.22), inset 0 1px 0 rgba(255, 232, 165, 0.35);
    border-color: rgba(255, 210, 105, 0.65);
  }
  50% {
    box-shadow: 0 20px 52px rgba(245, 185, 66, 0.42), 0 0 30px rgba(255, 203, 92, 0.42), inset 0 1px 0 rgba(255, 240, 190, 0.55);
    border-color: rgba(255, 224, 130, 0.95);
  }
}
.podium-card.first {
  transform: translateY(-10px) translateZ(14px);
  background: linear-gradient(155deg, rgba(255, 203, 92, 0.24), rgba(140, 95, 255, 0.08) 55%, rgba(255, 255, 255, 0.04));
  animation: goldAuraPulse 3s infinite ease-in-out;
  margin-top: 14px;
}
.podium-card.first:hover {
  transform: translateY(-14px) rotateX(4deg);
}
.podium-crown {
  position: absolute;
  top: -19px;
  left: 50%;
  transform: translateX(-50%);
  width: 30px;
  height: 24px;
  display: flex;
  align-items: center;
  justify-content: center;
  filter: drop-shadow(0 4px 10px rgba(255, 196, 54, 0.75));
  animation: crownFloat 2.6s infinite ease-in-out;
  pointer-events: none;
}
.podium-card.second {
  transform: translateZ(6px);
  background: linear-gradient(155deg, rgba(205, 216, 230, 0.18), rgba(255, 255, 255, 0.03));
  box-shadow: 0 12px 30px rgba(180, 200, 225, 0.14), inset 0 1px 0 rgba(255, 255, 255, 0.18);
}
.podium-card.third {
  transform: translateZ(4px);
  background: linear-gradient(155deg, rgba(205, 133, 82, 0.18), rgba(255, 255, 255, 0.03));
  box-shadow: 0 12px 30px rgba(190, 125, 82, 0.14), inset 0 1px 0 rgba(255, 255, 255, 0.15);
}


.chat-milestone {
  display: inline-flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  flex: 0 0 auto;
  min-width: 27px;
  padding: 2px 5px;
  margin-left: 6px;
  border-radius: 6px;
  background: rgba(245, 185, 66, 0.13);
  border: 1px solid rgba(245, 185, 66, 0.42);
  color: #f6d889;
  line-height: 1;
  vertical-align: middle;
}
.chat-milestone strong { font-size: 9px; font-weight: 900; }
.chat-milestone small { margin-top: 2px; font-size: 6px; font-weight: 800; letter-spacing: .35px; text-transform: uppercase; opacity: .82; }
.chat-milestone.elite-5k { background: rgba(236, 72, 153, 0.13); border-color: rgba(244, 114, 182, 0.48); color: #f9b8da; }
.chat-milestone.elite-10k { background: rgba(59, 130, 246, 0.16); border-color: rgba(96, 165, 250, 0.58); color: #bfdbfe; }
.chat-milestone.elite-20k { background: rgba(245, 185, 66, 0.2); border-color: rgba(255, 220, 120, 0.72); color: #fff0b3; }

/* LIVE TREND INDICATORS (GREEN / RED LIGHT GLOW) */
.trend-pill {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 1px;
  padding: 1px 3px;
  border-radius: 5px;
  font-size: 8px;
  font-weight: 800;
  margin-left: 5px;
  vertical-align: middle;
}
.trend-up {
  color: #34d399;
  background: rgba(16, 185, 129, 0.16);
  border: 1px solid rgba(52, 211, 153, 0.45);
  box-shadow: 0 0 10px rgba(16, 185, 129, 0.45);
}
.trend-down {
  color: #fb7185;
  background: rgba(244, 63, 94, 0.16);
  border: 1px solid rgba(251, 113, 133, 0.45);
  box-shadow: 0 0 10px rgba(244, 63, 94, 0.45);
}
.trend-pill svg {
  width: 8px;
  height: 8px;
  stroke-width: 2.6;
}

/* ACHIEVEMENT BADGES / MILESTONES ("1000" & MORE) */
.milestone-badges {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  flex-wrap: wrap;
  margin-left: 4px;
}
.milestone-badge {
  display: inline-flex;
  align-items: center;
  gap: 3px;
  padding: 2px 6px;
  border-radius: 999px;
  font-size: 9px;
  font-weight: 800;
  letter-spacing: 0.3px;
  background: linear-gradient(135deg, rgba(245, 185, 66, 0.22), rgba(139, 92, 246, 0.22));
  border: 1px solid rgba(245, 185, 66, 0.48);
  color: #fde68a;
  box-shadow: 0 0 10px rgba(245, 185, 66, 0.22);
}
.milestone-badge.elite-5k {
  background: linear-gradient(135deg, rgba(236, 72, 153, 0.24), rgba(139, 92, 246, 0.28));
  border-color: rgba(244, 114, 182, 0.55);
  color: #fbcfe8;
  box-shadow: 0 0 10px rgba(236, 72, 153, 0.28);
}
.milestone-badge svg {
  width: 9px;
  height: 9px;
}

/* PREMIUM ROW DETAILS */
.username { width:100%; gap:7px; }
.username-text { flex:0 1 auto; max-width:42%; }
.username-spacer { flex:1 1 auto; min-width:8px; }
.chat-milestone { flex-direction:row; align-items:center; gap:4px; min-width:0; padding:4px 7px; margin:0; border-radius:8px; white-space:nowrap; box-shadow:0 0 12px rgba(245,185,66,.12); }
.chat-milestone svg { width:12px; height:12px; fill:none; stroke:currentColor; stroke-width:1.8; stroke-linecap:round; stroke-linejoin:round; }
.chat-milestone strong { font-size:9px; }
.chat-milestone small { margin:0; font-size:7px; }
.chat-milestone.elite-5k { box-shadow:0 0 14px rgba(236,72,153,.2); }
.chat-milestone.elite-10k { box-shadow:0 0 16px rgba(96,165,250,.24); }
.chat-milestone.elite-20k { box-shadow:0 0 18px rgba(245,185,66,.3); }
.trend-pill { flex:0 0 auto; margin-left:0; padding:3px 6px; gap:3px; font-size:10px; font-weight:950; border-radius:7px; white-space:nowrap; }
.premium-mod-icon { display:flex!important; align-items:center; justify-content:center; }
.mod-icon.premium-mod-icon { width:21px; height:21px; border-radius:7px; background:linear-gradient(145deg,#fff0b0,#d99a32 55%,#8d5a13); color:#261704; border:1px solid rgba(255,239,177,.8); box-shadow:0 0 13px rgba(245,185,66,.42), inset 0 1px 2px rgba(255,255,255,.65); }
.premium-mod-icon svg { width:15px; height:15px; fill:currentColor; stroke:#fff2c6; stroke-width:1.2; stroke-linecap:round; stroke-linejoin:round; }
.chat-number { display:flex; align-items:center; justify-content:flex-end; gap:6px; }
.metric-icon { display:inline-flex; align-items:center; justify-content:center; width:16px; height:16px; font-size:12px; color:#a99aff; filter:drop-shadow(0 0 5px rgba(169,154,255,.35)); }
.title { background:linear-gradient(100deg,#fff 5%,#d9caff 48%,#9e8cff 85%); -webkit-background-clip:text; background-clip:text; color:transparent; text-shadow:0 8px 28px rgba(137,111,255,.18); letter-spacing:-1.1px; }
.eyebrow { color:#c4b5fd; letter-spacing:3px; font-weight:900; }
@media(max-width:520px){ .username-text{max-width:36%;font-size:12px}.chat-milestone{padding:3px 5px;gap:3px}.chat-milestone svg{width:10px;height:10px}.chat-milestone strong{font-size:8px}.chat-milestone small{font-size:6px}.trend-pill{font-size:9px;padding:3px 5px}.username{gap:5px}.metric-icon{width:13px;font-size:10px} }


/* premium row alignment and icon details */
.username { display:flex; align-items:center; min-width:0; }
.username-text { flex:0 1 auto; max-width:42%; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
.username-spacer { flex:1 1 auto; min-width:6px; }
.chat-milestone { flex:0 0 auto; flex-direction:row; align-items:center; gap:4px; }
.chat-milestone svg { width:12px; height:12px; fill:none; stroke:currentColor; stroke-width:1.8; }
.trend-pill { display:inline-flex; align-items:center; justify-content:center; gap:3px; min-width:27px; }
.trend-pill svg { width:12px; height:12px; fill:none; stroke:currentColor; stroke-width:2; stroke-linecap:round; stroke-linejoin:round; }
.mod-icon.premium-mod-icon { display:flex; align-items:center; justify-content:center; }
.mod-icon.premium-mod-icon svg { width:15px; height:15px; }
.mod-icon.managing-mod-icon { background:linear-gradient(145deg,#f2e8ff,#b78cff 48%,#6535a8)!important; color:#24103f!important; border:1px solid rgba(231,210,255,.9)!important; box-shadow:0 0 15px rgba(171,112,255,.55),inset 0 1px 2px rgba(255,255,255,.7)!important; }
.metric-icon { display:inline-flex; align-items:center; justify-content:center; width:16px; margin-right:5px; }

/* requested compact milestone + accurate rank movement */
.username { flex-wrap: wrap; }
.username-text { flex: 0 1 auto; max-width: none !important; min-width: 0; overflow: visible !important; text-overflow: clip !important; white-space: normal !important; overflow-wrap: anywhere; }
.username-spacer { flex: 1 1 8px; min-width: 8px; }
.chat-milestone { display: inline-flex; flex-direction: row; align-items: center; justify-content: center; gap: 2px; min-width: 0; padding: 2px 4px; margin: 0; border-radius: 5px; line-height: 1; white-space: nowrap; }
.chat-milestone strong { font-size: 8px; font-weight: 900; }\n.chat-number { display:flex; align-items:center; justify-content:flex-end; gap:3px; }\n.chat-number .chat-milestone { flex:0 0 auto; }\n.chat-number .milestone-badges { display:inline-flex; align-items:center; gap:2px; }\n.points-chat-icon { display:block; width:11px; height:11px; fill:none; stroke:currentColor; stroke-width:1.8; stroke-linecap:round; stroke-linejoin:round; }
.chat-milestone small { display: none !important; }
.chat-milestone .milestone-sparkle { display:inline-flex; align-items:center; justify-content:center; gap:2px; font-size:8px; line-height:1; font-weight:900; }\n.chat-milestone .milestone-chat-icon { display:block; width:8px !important; height:8px !important; flex:0 0 8px; }\n.chat-milestone strong { display:inline-block; font-size:8px !important; line-height:1; font-weight:900; }
.trend-pill { display: inline-flex; align-items: center; justify-content: center; gap: 2px; min-width: 0; margin: 0; padding: 0; border: 0 !important; border-radius: 0; background: transparent !important; box-shadow: none !important; font-size: 10px; line-height: 1; font-weight: 900; white-space: nowrap; }
.trend-pill .trend-arrow { font-size: 15px; line-height: 1; font-weight: 900; }
.trend-up { color: #34d399; }
.trend-down { color: #fb7185; }
@media(max-width:520px) { .username-text { max-width: none !important; font-size: 12px; } .chat-milestone { padding: 2px 4px; } .chat-milestone strong { font-size: 8px; } .chat-milestone .milestone-sparkle { font-size: 8px; } .trend-pill { font-size: 9px; } .trend-pill .trend-arrow { font-size: 14px; } }

/* COMPACT SINGLE-LINE CATEGORY TABS */
.board-tabs{
  display:grid!important;
  grid-template-columns:repeat(5,minmax(0,1fr));
  align-items:stretch;
  gap:5px!important;
  width:100%;
  min-width:0;
  overflow:visible!important;
  white-space:normal;
}
.board-tabs button{
  display:flex!important;
  flex-direction:row!important;
  align-items:center!important;
  justify-content:center!important;
  gap:4px!important;
  min-width:0!important;
  width:100%;
  padding:7px 2px!important;
  border-radius:12px!important;
  white-space:nowrap!important;
  font-size:9px!important;
  line-height:1!important;
  font-weight:750;
  letter-spacing:-.15px;
}
.board-tabs .tab-icon{
  display:inline-flex;
  flex:0 0 auto;
  align-items:center;
  justify-content:center;
  font-size:21px;
  line-height:1;
  font-weight:800;
}
.board-tabs .tab-label{display:inline-block;min-width:0;font-size:9px;line-height:1;}
.board-tabs .tab-icon{font-family:Arial,-apple-system,BlinkMacSystemFont,sans-serif;font-size:22px;font-weight:800;line-height:1;display:inline-flex;align-items:center;justify-content:center;min-width:21px;}
@media(max-width:520px){.board-tabs .tab-icon{font-size:21px;min-width:20px;}}
.board-tabs .tab-points{color:#B69CFF}
.board-tabs .tab-gems{color:#F5C96A}
.board-tabs .tab-xp{color:#75B9FF}
.board-tabs .tab-level{color:#75D6B0}
.board-tabs .tab-mods{color:#F08BCB}
.board-tabs button.active .tab-label{color:#fff}
@media(max-width:520px){
  .board-tabs{gap:4px!important}
  .board-tabs button{gap:3px!important;padding:8px 1px!important;border-radius:10px!important}
  .board-tabs .tab-icon{font-size:20px}
  .board-tabs .tab-label{font-size:8px;letter-spacing:-.25px}
}

.trend-pill .trend-arrow { display:inline-flex; align-items:center; justify-content:center; width:14px; height:14px; }
.trend-pill .trend-arrow svg { display:block; width:14px; height:14px; fill:none; stroke:currentColor; stroke-width:2.5; stroke-linecap:round; stroke-linejoin:round; }
.podium-rank .trend-pill { margin-left:5px; vertical-align:middle; }
@media(max-width:520px) { .trend-pill .trend-arrow, .trend-pill .trend-arrow svg { width:12px; height:12px; } }
.rank-stack { display:flex; flex-direction:column; align-items:center; justify-content:center; gap:2px; }
.rank-mode-icon { font-size:12px; line-height:1; opacity:.9; }

.header-actions{display:flex;align-items:center;gap:10px;flex-shrink:0}
.viewer-login{display:inline-flex;align-items:center;justify-content:center;gap:8px;min-height:40px;max-width:220px;padding:0 13px;border:1px solid rgba(255,255,255,.12);border-radius:999px;background:rgba(255,255,255,.055);color:#f5f7fb;font-size:11px;font-weight:800;letter-spacing:.3px;cursor:pointer;transition:background .2s,border-color .2s,transform .2s}
.viewer-login:hover{background:rgba(255,255,255,.10);border-color:rgba(255,255,255,.25);transform:translateY(-1px)}
.viewer-login svg{width:17px;height:17px;fill:#ff3045;flex:0 0 17px}.viewer-login span{display:block;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:170px}
.viewer-login.signed-in{border-color:rgba(52,211,153,.35);color:#86efac}
@media(max-width:520px){.header{align-items:center;gap:8px}.header-actions{gap:6px}.viewer-login{min-height:36px;max-width:145px;padding:0 10px;font-size:10px}.viewer-login svg{width:15px;height:15px;flex-basis:15px}.viewer-login span{max-width:105px}.live-badge{padding:7px 9px;font-size:9px}}

.profile-card{width:min(620px,100%);max-height:min(88vh,900px);overflow:auto;padding:22px!important;border:1px solid rgba(255,255,255,.09);background:linear-gradient(160deg,#171923,#101117 70%)!important}
.profile-head{align-items:center;gap:16px;padding:4px 2px 18px;border-bottom:1px solid rgba(255,255,255,.08)}
.profile-identity strong{font-size:20px;letter-spacing:-.3px}
.profile-rank-line,.profile-role{margin-top:5px}
.profile-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:9px;margin:16px 0}
.profile-stat{min-width:0;padding:12px;border:1px solid rgba(255,255,255,.07);border-radius:13px;background:rgba(255,255,255,.035)}
.profile-stat-copy small{display:block;color:#9298a8;font-size:10px;text-transform:uppercase;letter-spacing:.7px}
.profile-stat-copy strong{display:block;margin-top:5px;font-size:17px}
.profile-section,.profile-panel{margin-top:12px;padding:15px;border:1px solid rgba(255,255,255,.075);border-radius:15px;background:rgba(255,255,255,.025)}
.profile-section-head,.profile-panel-title{display:flex;align-items:center;gap:8px;font-size:12px;font-weight:800;letter-spacing:.7px;text-transform:uppercase}
.profile-detail-grid{margin-top:12px}
.profile-footer-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;margin-top:12px}
.profile-footer-item{min-width:0;padding:12px;border-radius:13px;background:rgba(255,255,255,.035)}
.profile-interactions{margin-top:12px}
.profile-panel-heading{display:flex;align-items:center;justify-content:space-between;gap:12px}
.profile-muted{margin:6px 0 0;color:#9298a8;font-size:11px;line-height:1.5}
.profile-like-button,.profile-comment-form button{border:1px solid rgba(167,139,250,.3);border-radius:999px;background:rgba(139,92,246,.14);color:#e8ddff;padding:9px 13px;font-size:12px;font-weight:700;cursor:pointer}
.profile-like-button b{margin-left:4px}
.profile-like-button:disabled{opacity:.4;cursor:not-allowed}
.profile-comment-form{display:flex;gap:8px;margin:14px 0}
.profile-comment-form input{flex:1;min-width:0;border:1px solid rgba(255,255,255,.1);border-radius:11px;background:rgba(255,255,255,.045);color:#fff;padding:11px 12px;outline:none}
.profile-comment-form input:focus{border-color:rgba(167,139,250,.55)}
.profile-comments{display:grid;gap:8px;margin-top:12px}
.profile-comment{display:flex;justify-content:space-between;gap:10px;padding:11px 12px;border-radius:12px;background:rgba(255,255,255,.035)}
.profile-comment-body{min-width:0;flex:1}
.profile-comment-meta{display:flex;align-items:center;gap:8px}
.profile-comment-meta strong{font-size:11px}
.profile-comment-meta span{color:#747b8c;font-size:10px}
.profile-comment p{margin:5px 0 0;font-size:12px;line-height:1.5;overflow-wrap:anywhere;color:#d8dbe4}
.profile-comment-delete{border:0;background:transparent;color:#a8aabb;font-size:20px;cursor:pointer}
.profile-no-comments,.profile-signin-hint{padding:10px 0}
@media(max-width:480px){.profile-card{padding:16px!important}.profile-grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:7px}.profile-footer-grid{grid-template-columns:1fr}.profile-stat{padding:10px}.profile-stat-copy strong{font-size:15px}}
/* Compact profile overview: keep the full summary visible without a long modal scroll. */
.profile-modal{padding:8px}
.profile-card{width:min(740px,calc(100vw - 20px));max-height:calc(100dvh - 16px);padding:15px!important;border-radius:22px;overflow-y:auto}
.profile-close{top:10px;right:10px}
.profile-head{gap:12px;margin:8px 34px 12px 0;padding-bottom:12px}
.profile-avatar-wrap,.profile-head img{width:64px;height:64px}
.profile-avatar-wrap{flex-basis:64px}
.profile-identity strong{font-size:clamp(18px,3vw,23px)}
.profile-rank-line,.profile-role{font-size:11px}
.profile-grid{grid-template-columns:repeat(3,minmax(0,1fr));gap:7px;margin:10px 0}
.profile-stat{min-height:62px;padding:8px 10px;gap:8px;border-radius:13px}
.profile-stat-icon{flex-basis:27px;width:27px;height:27px}
.profile-stat-icon svg{width:23px;height:23px}
.profile-stat-copy small{font-size:9px;letter-spacing:.4px}
.profile-stat-copy strong{font-size:15px;margin-top:3px}
.profile-section,.profile-panel{margin-top:8px;padding:10px;border-radius:14px}
.profile-section-head{padding:3px 4px 8px;font-size:12px}
.profile-section-head svg{width:18px;height:18px}
.profile-detail-grid{padding:7px 2px}
.profile-detail{gap:6px;padding:5px 7px}
.profile-detail svg{flex-basis:20px;width:20px;height:20px}
.profile-detail span{font-size:9px}
.profile-detail strong{font-size:13px;margin-top:2px}
.profile-footer-grid{gap:7px;margin-top:7px}
.profile-footer-item{gap:7px;padding:6px 4px}
.profile-footer-item svg{flex-basis:22px;width:22px;height:22px}
.profile-footer-item small{font-size:9px}
.profile-footer-item strong{font-size:11px;margin-top:2px;overflow-wrap:anywhere}
.profile-panel-heading{gap:8px}
.profile-panel-title{font-size:11px}
.profile-muted{font-size:10px;margin-top:3px}
.profile-like-button,.profile-comment-form button{padding:7px 10px;font-size:11px}
.profile-comment-form{margin:8px 0}
.profile-comment-form input{padding:8px 10px;font-size:12px}
.profile-comments{gap:5px;margin-top:7px;max-height:112px;overflow-y:auto;padding-right:2px}
.profile-comment{padding:7px 9px;border-radius:9px}
.profile-comment-meta strong{font-size:10px}
.profile-comment-meta span{font-size:9px}
.profile-comment p{font-size:11px;line-height:1.35;margin-top:3px}
.profile-no-comments,.profile-signin-hint{padding:5px 0}
@media(max-width:520px){
  .profile-card{width:calc(100vw - 14px);max-height:calc(100dvh - 12px);padding:12px!important;border-radius:18px}
  .profile-head{margin:5px 30px 9px 0;gap:9px;padding-bottom:9px}
  .profile-avatar-wrap,.profile-head img{width:54px;height:54px}
  .profile-avatar-wrap{flex-basis:54px}
  .profile-grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:6px;margin:8px 0}
  .profile-stat{min-height:54px;padding:7px 8px;gap:6px}
  .profile-stat-icon{flex-basis:23px;width:23px;height:23px}
  .profile-stat-icon svg{width:20px;height:20px}
  .profile-stat-copy small{font-size:8px}
  .profile-stat-copy strong{font-size:14px}
  .profile-detail-grid{grid-template-columns:repeat(3,minmax(0,1fr));padding:5px 0}
  .profile-detail{display:block;text-align:center;padding:5px 2px}
  .profile-detail svg{width:17px;height:17px;margin:0 auto 3px}
  .profile-detail span{font-size:8px;white-space:normal}
  .profile-detail strong{font-size:12px}
  .profile-footer-grid{grid-template-columns:1fr 1fr;gap:4px}
  .profile-footer-item{align-items:flex-start}
  .profile-footer-item svg{flex-basis:18px;width:18px;height:18px}
  .profile-footer-item small{font-size:8px}
  .profile-footer-item strong{font-size:10px}
  .profile-comments{max-height:92px}
}



/* emLee integrated header artwork + matching night-racing palette */
body {
  background-color: #0b0d0b;
  background-image:
    radial-gradient(ellipse at 12% 0%, rgba(104,72,42,.20), transparent 34%),
    radial-gradient(ellipse at 92% 12%, rgba(105,45,36,.16), transparent 32%),
    radial-gradient(ellipse at 50% 100%, rgba(92,78,48,.08), transparent 38%);
}
body::before {
  background:
    radial-gradient(circle at 20% 10%, rgba(128,88,50,.12), transparent 30%),
    radial-gradient(circle at 85% 20%, rgba(120,48,42,.10), transparent 28%),
    radial-gradient(circle at 50% 100%, rgba(148,112,65,.06), transparent 35%);
}
.header {
  position: relative;
  isolation: isolate;
  overflow: visible;
  min-height: 176px;
  padding: 16px 0 20px;
  align-items: center;
  margin-bottom: 15px;
}
.header::before {
  content: "";
  position: absolute;
  z-index: -2;
  top: -16px;
  left: 50%;
  transform: translateX(-50%);
  width: 100vw;
  height: min(100vw, 520px);
  background-image: url("https://raw.githubusercontent.com/liyas2002/lee/main/73F02C6F-7C02-4C3C-BD11-7450A514F005.png");
  background-repeat: no-repeat;
  background-position: center top;
  background-size: 100% auto;
  opacity: .94;
  filter: saturate(.94) contrast(1.04);
  -webkit-mask-image: linear-gradient(to bottom, #000 0%, #000 24%, rgba(0,0,0,.78) 48%, rgba(0,0,0,.30) 72%, transparent 100%);
  mask-image: linear-gradient(to bottom, #000 0%, #000 24%, rgba(0,0,0,.78) 48%, rgba(0,0,0,.30) 72%, transparent 100%);
  pointer-events: none;
}
.header::after {
  content: "";
  position: absolute;
  z-index: -1;
  top: -16px;
  left: 50%;
  transform: translateX(-50%);
  width: 100vw;
  height: min(100vw, 520px);
  background:
    linear-gradient(90deg, rgba(8,10,9,.78) 0%, rgba(8,10,9,.48) 34%, rgba(8,10,9,.08) 72%, rgba(8,10,9,.04) 100%),
    linear-gradient(to bottom, rgba(8,10,9,.02) 0%, rgba(8,10,9,.06) 38%, rgba(8,10,9,.42) 68%, rgba(11,13,11,.94) 100%);
  pointer-events: none;
}
.header .brand, .header .header-actions { position: relative; z-index: 1; }
.emlee-signature {
  position: static;
  display: block;
  z-index: auto;
  margin: 3px 0 0 2px;
  color: #e1b77e;
  font-size: 8px;
  line-height: 1.2;
  font-weight: 800;
  letter-spacing: 1.6px;
  text-shadow: 0 2px 12px rgba(0,0,0,.85);
  pointer-events: none;
}
.eyebrow { color: #c6a477; }
.created-by { color: #d4a36e; }
.title {
  background: linear-gradient(100deg,#fff3df 18%,#e0b887 65%,#b86b52);
  -webkit-background-clip: text;
  background-clip: text;
}
.live-badge { border-color: rgba(206,151,99,.30); background: rgba(103,57,42,.20); }
.mini-live-strip, .podium-section, .mvp-card, .search-wrap, .leaderboard-section,
.tab-button, .stat, .podium-card, .viewer-login {
  border-color: rgba(185,145,100,.18);
}
.shop-open { border:1px solid rgba(231,189,118,.42); border-radius:999px; background:rgba(30,24,18,.78); color:#f2d4a2; padding:9px 13px; font:inherit; font-size:11px; font-weight:800; cursor:pointer; backdrop-filter:blur(12px); }
.shop-modal { position:fixed; inset:0; z-index:10020; display:none; align-items:center; justify-content:center; padding:16px; background:rgba(0,0,0,.76); backdrop-filter:blur(12px); }
.shop-modal.open { display:flex; }
.shop-card { width:min(560px,100%); max-height:min(86vh,760px); overflow:auto; border:1px solid rgba(231,189,118,.25); border-radius:22px; background:linear-gradient(160deg,#171510,#0c0d10 62%); box-shadow:0 24px 90px rgba(0,0,0,.55); padding:20px; }
.shop-head { display:flex; align-items:center; justify-content:space-between; gap:12px; margin-bottom:8px; }
.shop-title { color:#f0d1a0; font-size:20px; font-weight:850; }
.shop-close { border:0; background:rgba(255,255,255,.08); color:#fff; border-radius:50%; width:34px; height:34px; font-size:20px; cursor:pointer; }
.shop-balance { color:#e9c47d; font-size:13px; margin:8px 0 16px; }
.shop-grid { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:10px; }
.shop-item { border:1px solid rgba(231,189,118,.18); border-radius:15px; padding:13px; background:rgba(255,255,255,.035); min-width:0; }
.shop-item strong { display:block; font-size:13px; color:#f4ead9; margin-bottom:5px; }
.shop-item p { min-height:34px; margin:0 0 12px; color:#a9a5a0; font-size:11px; line-height:1.45; }
.shop-item-foot { display:flex; align-items:center; justify-content:space-between; gap:8px; }
.shop-price { color:#e8c47f; font-size:12px; font-weight:800; white-space:nowrap; }
.shop-buy { border:0; border-radius:999px; padding:8px 12px; color:#17120b; background:linear-gradient(100deg,#f0d19a,#bd8850); font-size:11px; font-weight:850; cursor:pointer; }
.shop-buy:disabled { opacity:.45; cursor:wait; }
.shop-status { min-height:18px; color:#d9c6a7; font-size:11px; margin:12px 0; }
.shop-subhead { color:#e9d3ad; font-size:11px; text-transform:uppercase; letter-spacing:1.4px; margin:16px 0 8px; }
.shop-inventory,.shop-history { color:#aaa7a2; font-size:11px; line-height:1.7; }
.shop-lookup{display:grid;gap:6px;margin:12px 0}.shop-lookup label{font-size:10px;color:#aaa7a2;text-transform:uppercase;letter-spacing:.12em}.shop-lookup-row{display:flex;gap:8px}.shop-lookup-row input{min-width:0;flex:1;background:#111512;border:1px solid rgba(231,189,118,.25);border-radius:10px;padding:10px 12px;color:#f4eee3;font:inherit}.shop-lookup-row button{border:1px solid rgba(231,189,118,.35);border-radius:10px;background:rgba(231,189,118,.12);color:#e7bd76;padding:0 16px;font:inherit;cursor:pointer}.shop-item .shop-live-only{font-size:10px;color:#aaa7a2;display:block;margin-top:8px}.shop-item .shop-owned{font-size:10px;color:#e7bd76;display:block;margin-top:8px}
.shop-history-row { display:flex; justify-content:space-between; gap:12px; padding:6px 0; border-bottom:1px solid rgba(255,255,255,.06); }
.shop-vip-badge,.shop-title-badge { display:inline-flex; align-items:center; margin-left:6px; padding:2px 6px; border-radius:6px; font-size:8px; font-weight:900; letter-spacing:.7px; vertical-align:middle; }
.shop-vip-badge { color:#17120b; background:linear-gradient(100deg,#f5df9e,#bd8b4b); }
.shop-title-badge { color:#e7bd76; border:1px solid rgba(231,189,118,.4); }
.shop-name-colored { color:#e7bd76 !important; text-shadow:0 0 12px rgba(231,189,118,.2); }
.user-row.shop-highlighted { border-color:rgba(231,189,118,.55) !important; background:linear-gradient(90deg,rgba(231,189,118,.10),rgba(231,189,118,.025)); }
@media(max-width:520px) {
  .shop-card { padding:16px; }
  .shop-grid { grid-template-columns:1fr; }
  .shop-item p { min-height:0; }
  .header { min-height: 142px; padding: 10px 0 16px; gap: 8px; }
  .header::before { width: 100vw; left: 50%; right: auto; height: 100vw; background-position: center top; background-size: 100% auto; opacity: .96; }
  .header::after { top: -10px; left: 50%; transform: translateX(-50%); width: 100vw; height: 100vw; background: linear-gradient(90deg,rgba(8,10,9,.82) 0%,rgba(8,10,9,.42) 38%,rgba(8,10,9,.06) 100%),linear-gradient(to bottom,rgba(8,10,9,.02) 0%,rgba(8,10,9,.08) 42%,rgba(8,10,9,.45) 72%,rgba(11,13,11,.96) 100%); }
  .emlee-signature { margin-top: 3px; font-size: 8px; letter-spacing: 1.6px; }
}


/* CHAT MILESTONE TIERS */
.chat-milestone.elite-1k {
  color:#e2e8f0;
  background:linear-gradient(135deg,rgba(203,213,225,.22),rgba(100,116,139,.12));
  border:1px solid rgba(226,232,240,.62);
  box-shadow:0 0 10px rgba(203,213,225,.18),inset 0 1px 0 rgba(255,255,255,.16);
}
.chat-milestone.elite-5k {
  color:#a5f3fc;
  background:linear-gradient(135deg,rgba(34,211,238,.22),rgba(37,99,235,.16));
  border:1px solid rgba(103,232,249,.68);
  box-shadow:0 0 13px rgba(34,211,238,.24),inset 0 1px 0 rgba(255,255,255,.16);
}
.chat-milestone.elite-10k {
  color:#e9d5ff;
  background:linear-gradient(135deg,rgba(168,85,247,.26),rgba(99,102,241,.2));
  border:1px solid rgba(216,180,254,.72);
  box-shadow:0 0 15px rgba(168,85,247,.27),inset 0 1px 0 rgba(255,255,255,.18);
}
.chat-milestone.elite-20k {
  gap:4px;
  padding:3px 7px;
  color:#fff0b3;
  background:linear-gradient(120deg,rgba(255,224,130,.28),rgba(173,112,24,.22) 48%,rgba(255,241,184,.16));
  border:1px solid rgba(255,220,120,.9);
  border-radius:7px;
  box-shadow:0 0 18px rgba(245,185,66,.38),inset 0 1px 0 rgba(255,248,210,.32);
}
.chat-milestone.elite-20k .milestone-chat-icon { display:none!important; }
.chat-milestone.elite-20k .milestone-sparkle::before {
  content:"♛";
  display:inline-block;
  font-size:12px;
  line-height:1;
  color:#ffe08a;
  text-shadow:0 0 7px rgba(255,215,100,.5);
}
.chat-milestone.elite-20k .milestone-sparkle::after {
  content:"LEGEND";
  display:inline-block;
  margin-left:2px;
  font-size:6px;
  font-weight:950;
  letter-spacing:.45px;
  color:#ffe7a1;
}
.chat-milestone.elite-20k strong {font-size:9px!important;color:#fff7d6;}
@media(max-width:520px) {
  .chat-milestone.elite-20k {padding:3px 5px;gap:3px;}
  .chat-milestone.elite-20k .milestone-sparkle::before {font-size:10px;}
  .chat-milestone.elite-20k .milestone-sparkle::after {font-size:5px;}
}

.podium-card{overflow:visible}.podium-card .podium-bg{position:absolute!important;inset:0!important;width:100%!important;height:100%!important;max-width:none!important;border:0!important;border-radius:inherit!important;object-fit:cover!important;filter:blur(2px) saturate(1.12)!important;opacity:.66!important;transform:scale(1.035)!important;z-index:0!important}.podium-card .podium-glass{border-radius:inherit;background:linear-gradient(180deg,rgba(8,10,22,.30),rgba(8,10,22,.68))}.podium-card .podium-avatar{position:relative;z-index:2}.podium-card .podium-rank,.podium-card .podium-name,.podium-card .podium-points,.podium-card .podium-label{position:relative;z-index:3;text-shadow:0 2px 8px rgba(0,0,0,.95)}.user-row.shop-highlighted,.profile-card.profile-shop-highlighted{position:relative;isolation:isolate;border:1px solid rgba(255,211,112,.9)!important;box-shadow:0 0 8px rgba(255,199,72,.42),0 0 20px rgba(255,184,55,.28),0 0 42px rgba(255,184,55,.14)!important}
.user-row.shop-highlighted>* ,.profile-card.profile-shop-highlighted>*{position:relative;z-index:2}
.user-row.shop-highlighted:before,.profile-card.profile-shop-highlighted:before{content:"";position:absolute;inset:1px;border-radius:inherit;pointer-events:none;z-index:1;background:linear-gradient(112deg,transparent 0%,rgba(255,229,157,.02) 38%,rgba(255,246,210,.34) 50%,rgba(255,206,91,.08) 58%,transparent 72%);background-size:240% 100%;animation:highlightShine 3s linear infinite}
.user-row.shop-highlighted:after,.profile-card.profile-shop-highlighted:after{content:"";position:absolute;inset:0;border-radius:inherit;pointer-events:none;z-index:3;background-image:linear-gradient(90deg,transparent,#fff0b0 48%,transparent),linear-gradient(180deg,transparent,#fff0b0 48%,transparent),linear-gradient(90deg,transparent,#d99727 48%,transparent),linear-gradient(180deg,transparent,#d99727 48%,transparent);background-size:100% 2px,2px 100%,100% 2px,2px 100%;background-position:-100% 0,100% -100%,100% 100%,-100% 0;background-repeat:no-repeat;animation:highlightBorderRun 2.4s linear infinite}
@keyframes highlightBorderRun{0%{background-position:-100% 0,100% -100%,100% 100%,-100% 0}25%{background-position:0 0,100% -100%,100% 100%,-100% 0}50%{background-position:0 0,100% 0,100% 100%,-100% 0}75%{background-position:0 0,100% 0,0 100%,-100% 0}100%{background-position:0 0,100% 0,0 100%,0 0}}
@keyframes highlightShine{0%{background-position:150% 0}100%{background-position:-90% 0}}
.profile-card.profile-shop-highlighted{overflow:hidden}
.avatar-wrap,.profile-avatar-wrap{position:relative;isolation:isolate}
.user-row{position:relative;isolation:isolate;overflow:hidden}
.user-row>.gem-field,.profile-card>.gem-field{position:absolute;inset:0;z-index:0;pointer-events:none;overflow:hidden;contain:paint}
.user-row>:not(.gem-field){position:relative;z-index:1}
.profile-card>.gem-field{z-index:1}
.profile-card>.profile-cover{position:absolute;z-index:0}
.profile-card>:not(.gem-field):not(.profile-cover){position:relative;z-index:2}
.gem-field{transform-style:preserve-3d}
.gem-crystal{position:absolute;display:block;width:clamp(12px,3.5vw,18px);height:clamp(14px,3.8vw,18px);opacity:.94;filter:drop-shadow(0 2px 3px rgba(0,0,0,.42)) drop-shadow(0 0 5px rgba(91,246,255,.78)) drop-shadow(0 0 10px rgba(132,113,255,.48));will-change:transform;perspective:70px}
.gem-crystal svg{display:block;width:100%;height:100%;overflow:visible;transform-origin:50% 50%;animation:gemCrystalSpin 5.2s ease-in-out infinite;filter:drop-shadow(0 1px 1px rgba(255,255,255,.28))}
.gem-crystal-a{left:3%;top:12%;animation:gemDriftA 8.5s ease-in-out infinite}
.gem-crystal-b{left:19%;top:72%;animation:gemDriftB 10s ease-in-out infinite -2s}
.gem-crystal-c{left:37%;top:9%;animation:gemDriftC 9.2s ease-in-out infinite -4s}
.gem-crystal-d{left:57%;top:66%;animation:gemDriftD 11s ease-in-out infinite -1s}
.gem-crystal-e{left:76%;top:14%;animation:gemDriftE 9.7s ease-in-out infinite -5s}
.gem-crystal-f{left:91%;top:72%;animation:gemDriftF 8.8s ease-in-out infinite -3s}
@keyframes gemCrystalSpin{0%,100%{transform:rotateY(-24deg) rotateZ(-8deg) scale(.94)}50%{transform:rotateY(180deg) rotateZ(8deg) scale(1.08)}}
@keyframes gemDriftA{0%,100%{transform:translate3d(0,0,0)}50%{transform:translate3d(34px,42px,0)}}
@keyframes gemDriftB{0%,100%{transform:translate3d(0,0,0)}50%{transform:translate3d(-26px,-36px,0)}}
@keyframes gemDriftC{0%,100%{transform:translate3d(0,0,0)}50%{transform:translate3d(28px,48px,0)}}
@keyframes gemDriftD{0%,100%{transform:translate3d(0,0,0)}50%{transform:translate3d(-42px,-30px,0)}}
@keyframes gemDriftE{0%,100%{transform:translate3d(0,0,0)}50%{transform:translate3d(-36px,44px,0)}}
@keyframes gemDriftF{0%,100%{transform:translate3d(0,0,0)}50%{transform:translate3d(-24px,-42px,0)}}
.profile-shop-badges,.profile-meta-line{display:flex;flex-wrap:wrap;align-items:center;gap:5px;max-width:100%;min-width:0;white-space:normal}.profile-shop-badge{white-space:normal;overflow-wrap:anywhere;max-width:100%;flex:0 1 auto}.profile-identity,.profile-head,.profile-card{min-width:0;max-width:100%}@media(max-width:520px){.profile-shop-badges{width:100%;flex-wrap:wrap}.profile-shop-badge{font-size:8px;padding:4px 6px}.gem-orbit{inset:-7px}}@media(prefers-reduced-motion:reduce){.gem-orbit,.gem-orbit svg{animation:none!important}}
.podium-card > .podium-crown{position:absolute!important;top:-22px!important;left:50%!important;transform:translateX(-50%)!important;z-index:5!important}.podium-card > .podium-rank,.podium-card > .podium-name,.podium-card > .podium-points,.podium-card > .podium-label{position:relative!important;z-index:3!important}
/* CRYSTAL NIGHT — mobile-first visual system */
:root{color-scheme:dark;--night:#070b1c;--line:rgba(151,164,255,.16)}
html,body{background:#070b1c!important;color:#f4f6ff}
body::before{inset:-10%;background:radial-gradient(ellipse at 15% 4%,rgba(120,78,255,.22),transparent 36%),radial-gradient(ellipse at 88% 22%,rgba(47,205,255,.14),transparent 34%),radial-gradient(ellipse at 50% 100%,rgba(96,64,205,.13),transparent 40%)}
.app{width:min(1120px,calc(100% - 24px));padding:18px 0 92px}
.header{min-height:190px;margin-bottom:14px}
.title{background:linear-gradient(100deg,#fff 8%,#c9b9ff 52%,#7deeff 100%);-webkit-background-clip:text;background-clip:text;color:transparent}
.live-badge{border-color:rgba(255,92,132,.35);background:rgba(255,61,112,.10);color:#ffe6ef}
.live-badge.live .live-dot{background:#ff466f;box-shadow:0 0 0 0 rgba(255,70,111,.55);animation:crystalLivePulse 1.7s ease-out infinite}
@keyframes crystalLivePulse{0%{box-shadow:0 0 0 0 rgba(255,70,111,.55)}75%,100%{box-shadow:0 0 0 9px rgba(255,70,111,0)}}
.mini-live-strip{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px;padding:12px;margin:0 0 18px;border:1px solid rgba(132,157,255,.2);border-radius:20px;background:linear-gradient(135deg,rgba(24,31,65,.84),rgba(13,21,43,.78));box-shadow:0 16px 40px rgba(0,0,0,.22),inset 0 1px rgba(255,255,255,.06);backdrop-filter:blur(16px)}
.mini-live-strip .stat-chip-icon{display:flex;align-items:center;justify-content:center;gap:6px;flex-wrap:wrap;min-height:64px;padding:8px 3px;border:1px solid rgba(143,162,255,.13);border-radius:13px;background:rgba(255,255,255,.035);font-size:9px;text-transform:uppercase;letter-spacing:.8px;color:#aab6d8}
.mini-live-strip .stat-chip-icon svg{width:17px;height:17px;color:#80eaff}
.mini-live-strip .stat-chip-icon b{display:block;width:100%;font-size:clamp(19px,5vw,27px);line-height:1.05;text-align:center;color:#fff;font-weight:900;letter-spacing:-.5px}
.mini-live-strip .mini-divider{display:none}
.mini-stream-title{grid-column:1/-1;flex:auto;margin:2px 3px 0;padding:10px 4px 1px;border-top:1px solid rgba(151,164,255,.12);font-size:12px;color:#d3dcf7}
.podium-section,.board,.mvp-card,.stream-card,.stat,.profile-card,.shop-card{border-color:var(--line)!important;background:linear-gradient(145deg,rgba(24,31,63,.84),rgba(10,17,38,.88))!important;box-shadow:0 18px 50px rgba(0,0,0,.28),inset 0 1px 0 rgba(255,255,255,.055)}
.podium-section{padding:16px;margin:18px 0 20px;border-radius:22px;background:linear-gradient(145deg,rgba(91,73,173,.19),rgba(22,48,83,.22))!important}
.podium-heading{color:#d8e7ff}
.podium-grid{display:flex;align-items:flex-end;gap:9px;min-height:260px;padding:25px 2px 0}
.podium-card{flex:1 1 0;min-width:0;border-radius:17px;padding:12px 5px 16px!important;display:flex;flex-direction:column;align-items:center;justify-content:flex-end;box-shadow:0 12px 28px rgba(0,0,0,.3)!important;transition:transform .28s ease,border-color .28s ease}
.podium-card.second{order:1;min-height:190px}
.podium-card.first{order:2;min-height:245px;border-color:rgba(255,218,126,.72)!important;box-shadow:0 0 0 1px rgba(255,221,142,.16),0 0 32px rgba(255,202,105,.22),0 20px 48px rgba(0,0,0,.38)!important;transform:translateY(-12px)}
.podium-card.third{order:3;min-height:172px}
.podium-card.first:before{content:"";position:absolute;inset:-45% -20% auto;height:90%;background:radial-gradient(ellipse,rgba(255,222,145,.28),transparent 68%);z-index:1;pointer-events:none}
.podium-card:after{content:none!important;display:none!important}
.podium-card .podium-bg{clip-path:inset(0 round 17px)}
.podium-card .podium-bg{filter:blur(5px) saturate(1.2)!important;opacity:.55!important}
.podium-card .podium-glass{background:linear-gradient(180deg,rgba(9,13,32,.18),rgba(7,11,28,.88))!important}
.podium-card .podium-avatar{width:40px;height:40px;border:2px solid rgba(146,232,255,.72);box-shadow:0 0 18px rgba(84,211,255,.25)}
.podium-card.first .podium-avatar{width:52px;height:52px;border-color:#ffe3a0;box-shadow:0 0 24px rgba(255,211,122,.42)}
.podium-card .podium-name{max-width:100%;overflow-wrap:anywhere;color:#fff;font-weight:850}
.podium-card .podium-points{color:#e9e5ff;font-weight:900}
.board{overflow:hidden;border-radius:22px}
.board-head{border-color:rgba(151,164,255,.13)}
.search-tools input{background:rgba(10,17,38,.84);border-color:rgba(137,160,255,.22);border-radius:14px}
.board-tabs button{background:rgba(18,27,55,.88);border-color:rgba(137,160,255,.2);color:#b9c7e8}
.board-tabs button.active{background:linear-gradient(110deg,#7657e8,#248cae);box-shadow:0 6px 18px rgba(93,105,230,.24)}
.user-row{border-color:rgba(143,161,255,.09);background:rgba(13,21,43,.54);transition:background .2s ease}
.user-row:hover{background:rgba(44,57,102,.42)}
.profile-modal{background:rgba(3,7,22,.82)}
.profile-card{background:linear-gradient(150deg,rgba(19,27,58,.96),rgba(8,14,33,.98) 75%)!important;border-color:rgba(129,163,255,.28)!important}
.profile-cover{position:absolute;top:0;left:0;right:0;height:172px;overflow:hidden;z-index:0;pointer-events:none}
.profile-cover:after{content:"";position:absolute;inset:0;background:linear-gradient(180deg,rgba(7,11,28,.24),rgba(7,11,28,.78) 68%,rgba(7,11,28,1))}
.profile-cover img{width:100%;height:100%;object-fit:cover;filter:blur(13px) saturate(1.2);opacity:.52;transform:scale(1.12)}
.profile-card>.profile-close,.profile-card>.profile-head,.profile-card>.profile-grid,.profile-card>#profileAchievements,.profile-card>#profileInteractions,.profile-card>.profile-footer-grid{position:relative;z-index:2}
.profile-head{padding-top:34px}
.profile-avatar-wrap{--level-progress:0%;isolation:isolate}
.profile-avatar-wrap:before{content:"";position:absolute;inset:-6px;border-radius:50%;padding:3px;background:conic-gradient(from -90deg,#70efff 0 var(--level-progress),rgba(142,157,213,.2) var(--level-progress) 100%);-webkit-mask:linear-gradient(#000 0 0) content-box,linear-gradient(#000 0 0);-webkit-mask-composite:xor;mask-composite:exclude;filter:drop-shadow(0 0 9px rgba(91,221,255,.42));pointer-events:none;z-index:3}
.profile-shop-badges{flex-wrap:wrap;min-width:0;max-width:100%}
.profile-meta-line{align-items:center;flex-wrap:wrap}
.profile-shop-badge{white-space:normal;overflow-wrap:anywhere}
.profile-title-badge{color:#eadcff;border-color:rgba(192,154,255,.5);background:rgba(144,99,235,.18)}
.shop-card{background:linear-gradient(150deg,#182143,#0a1229)!important;border-color:rgba(145,167,255,.22)!important}
.shop-item{border-color:rgba(131,161,255,.2);background:rgba(20,32,65,.62);border-radius:17px}
.shop-item strong{color:#f4f5ff}
.shop-buy{background:linear-gradient(100deg,#9c86ff,#65eaff);color:#071225}
.mobile-bottom-nav{display:none}
@media(max-width:650px){
.app{width:calc(100% - 16px);padding:12px 0 104px}
.header{min-height:158px;padding-top:10px;gap:7px}
.header-actions{flex-wrap:wrap;justify-content:flex-end;max-width:48%}
.live-badge{padding:6px 8px;font-size:8px}
.mini-live-strip{gap:6px;padding:9px}
.mini-live-strip .stat-chip-icon{min-height:68px;font-size:8px;gap:4px}
.mini-live-strip .stat-chip-icon b{font-size:22px}
.podium-section{padding:12px}
.podium-grid{gap:6px;min-height:222px;padding-top:20px}
.podium-card{padding:10px 3px 13px!important;border-radius:14px}
.podium-card.second{min-height:164px}
.podium-card.first{min-height:208px;transform:translateY(-9px)}
.podium-card.third{min-height:150px}
.podium-card .podium-avatar{width:32px;height:32px}
.podium-card.first .podium-avatar{width:42px;height:42px}
.podium-card .podium-name{font-size:10px}
.podium-card .podium-points{font-size:14px}
.profile-card{padding:18px!important}
.profile-cover{height:155px}
.profile-head{padding-top:30px}
.mobile-bottom-nav{position:fixed;z-index:10010;left:10px;right:10px;bottom:calc(9px + env(safe-area-inset-bottom));display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:4px;padding:7px;border:1px solid rgba(148,166,255,.24);border-radius:19px;background:rgba(8,14,34,.88);box-shadow:0 12px 38px rgba(0,0,0,.48),inset 0 1px rgba(255,255,255,.08);backdrop-filter:blur(22px);-webkit-backdrop-filter:blur(22px)}
.mobile-bottom-nav button{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:3px;min-width:0;min-height:48px;border:0;border-radius:13px;background:transparent;color:#aebde2;font:inherit;cursor:pointer}
.mobile-bottom-nav button:active{background:rgba(124,103,255,.2)}
.mobile-bottom-nav button span{font-size:18px;line-height:1;color:#8eeaff}
.mobile-bottom-nav button small{font-size:9px;font-weight:750;letter-spacing:.2px}
}
@media(prefers-reduced-motion:reduce){.live-badge.live .live-dot{animation:none}.podium-card,.user-row{transition:none}}

/* Compact mobile dashboard: tuned for a 390px viewport */
@media(max-width:520px){
  .app{width:calc(100% - 16px);padding:6px 0 66px}
  .header{min-height:0;padding:0;margin:0 0 6px;gap:5px;align-items:center}
  .brand{min-width:0}
  .title{font-size:24px;line-height:1.05;letter-spacing:-.8px;margin:0}
  .eyebrow,.created-by,.subtitle{display:none}
  .header-actions{gap:4px;max-width:none;flex-wrap:nowrap}
  .shop-open{min-height:27px;padding:0 7px;font-size:9px}
  .viewer-login{min-height:27px;max-width:82px;padding:0 7px;font-size:8px;gap:4px}
  .viewer-login svg{width:12px;height:12px;flex-basis:12px}
  .viewer-login span{max-width:55px}
  .live-badge{min-height:25px;padding:4px 6px;font-size:7px;gap:4px}
  .mini-live-strip{grid-template-columns:repeat(3,minmax(0,1fr));gap:4px;padding:5px 6px;margin:0 0 8px;border-radius:12px}
  .mini-live-strip .stat-chip-icon{min-width:0;min-height:34px;display:flex;flex-direction:row;flex-wrap:nowrap;align-items:center;justify-content:center;gap:3px;padding:3px 2px;border-radius:8px;font-size:7px;letter-spacing:0;text-transform:none;white-space:nowrap}
  .mini-live-strip .stat-chip-icon svg{width:11px;height:11px;flex:0 0 11px}
  .mini-live-strip .stat-chip-icon b{display:inline;width:auto;font-size:13px;line-height:1;text-align:left;letter-spacing:-.3px}
  .mini-live-strip .mini-divider{display:none}
  .mini-stream-title{grid-column:1/-1;min-width:0;width:100%;margin:0;padding:4px 2px 0;border-top:1px solid rgba(151,164,255,.1);font-size:9px;line-height:1.15}
  .podium-section{margin:0 0 8px;padding:7px 7px 8px;border-radius:14px}
  .podium-heading{margin:0 0 4px;font-size:9px;line-height:1.1;letter-spacing:.8px}
  .podium-grid{min-height:0;gap:5px;padding:11px 1px 0;align-items:stretch}
  .podium-card{min-height:132px!important;height:136px;justify-content:center;gap:2px;padding:5px 3px 7px!important;border-radius:11px}
  .podium-card.second{min-height:132px!important}
  .podium-card.first{height:144px;min-height:144px!important;transform:translateY(-3px)}
  .podium-card.third{min-height:132px!important}
  .podium-card .podium-bg{filter:blur(.6px) saturate(1.12)!important;opacity:.82!important;transform:scale(1.025)!important}
  .podium-card .podium-glass{background:linear-gradient(180deg,rgba(5,9,24,.34),rgba(5,9,24,.78))!important}
  .podium-card .podium-avatar{width:29px;height:29px;border-width:1px}
  .podium-card.first .podium-avatar{width:35px;height:35px}
  .podium-card .podium-crown{top:-15px!important}
  .podium-card .podium-rank{font-size:8px;margin:0 0 1px}
  .podium-card .podium-name{font-size:9px;line-height:1.1;margin:2px auto 1px}
  .podium-card .podium-points{font-size:12px;line-height:1.05}
  .podium-card .podium-label{font-size:7px;line-height:1;letter-spacing:.4px}
  .mvp-card{min-height:36px;gap:7px;margin:0 0 8px;padding:5px 8px;border-radius:11px}
  .mvp-kicker{font-size:8px;letter-spacing:.45px;white-space:nowrap}
  .mvp-content{gap:5px;font-size:10px;line-height:1.1}
  .mvp-content img{width:22px;height:22px}
  .mvp-count{font-size:8px}
  .mvp-empty{font-size:9px}
  .board{padding:8px;border-radius:14px}
  .board-head{margin-bottom:5px}
  .board-title{font-size:12px}
  .board-meta{font-size:8px}
  #leaderboard .search-tools{margin:0 0 5px}
  #leaderboard .search-tools input{height:29px;flex:1 1 100%;width:100%;padding:5px 9px;font-size:10px;border-radius:8px!important}
  #leaderboard .board-tabs{display:flex;flex-wrap:nowrap;gap:3px;margin:0 0 6px;overflow:hidden}
  #leaderboard .board-tabs button{flex:1 1 0;min-width:0;width:20%;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:2px;padding:4px 1px!important;border-radius:7px!important}
  #leaderboard .board-tabs .tab-icon{min-width:0;font-size:13px;line-height:1}
  #leaderboard .board-tabs .tab-label{font-size:7px;line-height:1;letter-spacing:-.2px}
  .user-row{margin:4px 0;border-radius:10px!important;padding:7px!important}
  .mobile-bottom-nav{left:8px;right:8px;bottom:calc(4px + env(safe-area-inset-bottom));height:52px;min-height:52px;gap:2px;padding:3px;border-radius:14px}
  .mobile-bottom-nav button{min-height:44px;height:44px;gap:1px;border-radius:9px}
  .mobile-bottom-nav button span{font-size:15px}
  .mobile-bottom-nav button small{font-size:8px;line-height:1}
  #liveActivityOverlay{z-index:10009}
  .live-activity-popup{position:absolute!important;top:auto!important;bottom:61px!important;left:0!important;right:0!important;margin:0 auto;width:max-content;max-width:calc(100vw - 24px);padding:5px 8px;border-radius:10px;gap:5px}
  .live-activity-avatar{width:18px;height:18px;flex-basis:18px}
  .live-activity-user,.live-activity-message{font-size:9px}
}
</style>
</head>
<body>
<div class="app">
<header class="header">
<div class="brand">
<div class="eyebrow">
live analytics
</div>
<h1 class="title">
Top Chat
</h1>
<div class="emlee-signature" aria-label="emLee">emLee</div>
<div class="created-by">
created by lee
</div>
<div class="subtitle">
real-time live chat leaderboard
</div>
</div>
<div class="header-actions">
<button id="shopOpen" class="shop-open" type="button">◈ gem shop</button>
<button id="viewerLogin" class="viewer-login" type="button" aria-label="Sign in with live chat code" title="Sign in with live chat code">
  <svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/><circle cx="12" cy="15" r="1"/></svg>
  <span id="viewerLoginLabel">Sign in</span>
</button>
<div id="liveBadge" class="live-badge">
<span class="live-dot"></span>
<span id="liveText">
offline
</span>
</div>
</div>
</header>

<section class="mini-live-strip" id="miniLiveStrip" aria-label="stream summary">
<span class="stat-chip-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/></svg><b id="watching">—</b> watching</span>
<span class="mini-divider"></span><span class="stat-chip-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg><b id="chatters">—</b> chatters</span>
<span class="mini-divider"></span><span class="stat-chip-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg><b id="duration">—</b> duration</span>
<span class="mini-stream-title" id="streamTitle">loading stream…</span>
</section>
<div id="liveActivityOverlay" aria-live="polite" aria-atomic="false"></div>
<section class="podium-section">
<div class="podium-heading">top 3 chatters</div>
<div id="topPodium" class="podium-grid"></div>
</section>
<section class="mvp-card" id="mvpCard" aria-label="mvp of the day">
<div class="mvp-kicker">mvp of the day</div>
<div class="mvp-content" id="mvpContent"><span class="mvp-empty">waiting for today's top chatter...</span></div>
</section>

<section class="board" id="leaderboard">
<div class="board-head">
<div class="board-title">all chatters</div>
<div id="updated" class="board-meta">updating...</div>
</div>
<div class="search-tools">
<input id="viewerSearch" type="search" placeholder="Search name" autocomplete="off">
</div>
<div class="board-tabs" id="boardTabs" aria-label="leaderboard categories">
<button class="active" data-mode="points" aria-label="chat points"><span class="tab-icon tab-points" aria-hidden="true">⟡</span><span class="tab-label">points</span></button>
<button data-mode="gems" aria-label="gems"><span class="tab-icon tab-gems" aria-hidden="true">◈</span><span class="tab-label">gems</span></button>
<button data-mode="xp" aria-label="xp"><span class="tab-icon tab-xp" aria-hidden="true">ϟ</span><span class="tab-label">xp</span></button>
<button data-mode="level" aria-label="level"><span class="tab-icon tab-level" aria-hidden="true">♛</span><span class="tab-label">level</span></button>
<button data-mode="mods" aria-label="moderators"><span class="tab-icon tab-mods" aria-hidden="true">⛨</span><span class="tab-label">mods</span></button>
</div>
<div id="userList" class="user-list">
<div class="empty">loading leaderboard...</div>
</div>
</section>
<div class="profile-modal" id="profileModal">
<div class="profile-card"><div class="profile-cover"><img id="profileCoverImage" alt="" aria-hidden="true"></div>
<button class="profile-close" id="profileClose"><span>Close</span><svg viewBox="0 0 24 24" aria-hidden="true"><path d="m6 6 12 12M18 6 6 18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg></button>
<div class="profile-head"><div class="profile-avatar-wrap"><img id="profileAvatar" alt=""><svg id="profileCrown" class="profile-crown" viewBox="0 0 24 24" aria-hidden="true"><path d="m2 18 2-11 5.5 4.5L12 4l2.5 7.5L20 7l2 11H2Z" fill="currentColor"/><path d="M3 20h18" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg><span id="profileVipCrown" class="profile-vip-crown" aria-label="vip" title="vip">♛</span></div><div class="profile-identity"><strong id="profileName"></strong><div class="profile-meta-line"><div id="profileRank" class="profile-rank-line"></div><div id="profileRole" class="profile-role"></div><div id="profileShopBadges" class="profile-shop-badges"></div></div></div></div>
<div class="profile-grid" id="profileStats"></div>
<div id="profileAchievements"></div>
<div id="profileInteractions" class="profile-interactions"></div>
<div id="profileFooter" class="profile-footer-grid"></div>
</div></div>
<div class="shop-modal" id="shopModal" aria-hidden="true">
  <div class="shop-card" role="dialog" aria-modal="true" aria-labelledby="shopHeading">
    <div class="shop-head"><div class="shop-title" id="shopHeading">◈ gems shop</div><button class="shop-close" id="shopClose" type="button" aria-label="close">×</button></div>
    <div class="shop-balance" id="shopBalance">sign in to view your Gems</div>
    <div class="shop-grid" id="shopCatalog"></div>
    <div class="shop-status" id="shopStatus" aria-live="polite"></div>
    <div class="shop-subhead">your collection</div><div class="shop-inventory" id="shopInventory">loading...</div>
    <div class="shop-subhead">purchase history</div><div class="shop-history" id="shopHistory">no purchases yet</div>
  </div>
</div>
<div class="footer">
crafted by lee
</div>
<nav class="mobile-bottom-nav" aria-label="main navigation"><button type="button" data-nav="home"><span aria-hidden="true">⌂</span><small>Home</small></button><button type="button" data-nav="ranks"><span aria-hidden="true">♛</span><small>Ranks</small></button><button type="button" data-nav="shop"><span aria-hidden="true">◈</span><small>Shop</small></button><button type="button" data-nav="profile"><span aria-hidden="true">◎</span><small>My Profile</small></button></nav>
</div>
<script src="/dashboard.js" defer></script>
<script src="/shop.js" defer></script>
</body>
</html>`;;

const SHOP_JS = "(function () {\n  var modal=document.getElementById(\"shopModal\"), openButton=document.getElementById(\"shopOpen\"), closeButton=document.getElementById(\"shopClose\"), catalogRoot=document.getElementById(\"shopCatalog\"), balanceRoot=document.getElementById(\"shopBalance\"), inventoryRoot=document.getElementById(\"shopInventory\"), historyRoot=document.getElementById(\"shopHistory\"), statusRoot=document.getElementById(\"shopStatus\");\n  function esc(v){return String(v==null?\"\":v).replace(/&/g,\"&amp;\").replace(/</g,\"&lt;\").replace(/>/g,\"&gt;\").replace(/\"/g,\"&quot;\").replace(/'/g,\"&#039;\");}\n  async function loadShop(){\n    if(catalogRoot)catalogRoot.innerHTML='<div class=\"shop-inventory\">loading your shop...</div>';\n    if(statusRoot)statusRoot.textContent=\"\";\n    try{\n      var response=await fetch(\"/api/shop\",{credentials:\"same-origin\",cache:\"no-store\"});\n      var data=await response.json().catch(function(){return {};});\n      if(response.status===401)throw new Error(\"sign in with the live chat code to view your Gems\");\n      if(!response.ok||!data.ok)throw new Error(data.error||\"shop unavailable\");\n      balanceRoot.textContent=(data.username||\"your account\")+\" \u00b7 \"+Number(data.balance||0).toLocaleString()+\" Gems\";\n      var inventory=data.inventory||{}, catalog=Array.isArray(data.catalog)?data.catalog:[];\n      var commands={mystery_box:\"!buy box\",name_color:\"!buy color\",chat_highlight:\"!buy highlight\",vip_badge:\"!buy vip\",special_title:\"!buy title\"};\n      catalogRoot.innerHTML=catalog.map(function(item){\n        var owned=!!(item.oneTime&&inventory[item.id]);\n        var count=item.id===\"mystery_box\"?Number(inventory.mystery_box&&inventory.mystery_box.count||0):0;\n        var status=owned?'<span class=\"shop-owned\">unlocked</span>':(count?'<span class=\"shop-owned\">owned \u00d7'+count+'</span>':'<span class=\"shop-live-only\">buy in live chat \u00b7 '+esc(commands[item.id]||\"!buy \"+item.id)+'</span>');\n        return '<article class=\"shop-item\"><strong>'+esc(item.name)+'</strong><p>'+esc(item.description)+'</p><div class=\"shop-item-foot\"><span class=\"shop-price\">\u25c8 '+Number(item.price).toLocaleString()+'</span><span>'+status+'</span></div></article>';\n      }).join(\"\");\n      var labels=[];if(inventory.name_color)labels.push(\"gold name color\");if(inventory.chat_highlight)labels.push(\"chat highlight\");if(inventory.vip_badge)labels.push(\"vip badge\");if(inventory.special_title)labels.push(\"gem collector title\");\n      var boxes=Number(inventory.mystery_box&&inventory.mystery_box.count||0);if(boxes)labels.push(\"mystery box \u00d7\"+boxes);\n      inventoryRoot.textContent=labels.length?labels.join(\" \u00b7 \"):\"no items unlocked yet\";\n      var history=Array.isArray(data.history)?data.history:[];\n      historyRoot.innerHTML=history.length?history.map(function(entry){var date=entry.createdAt?new Date(entry.createdAt).toLocaleDateString():\"\",amount=Number(entry.price||0);return '<div class=\"shop-history-row\"><span>'+esc(entry.itemName||entry.itemId)+(entry.reward?\" \u00b7 +\"+esc(entry.reward)+\" Gems\":\"\")+'</span><span>'+(amount?\"\u2212\"+amount+\" \u25c8 \u00b7 \":\"\")+esc(date)+'</span></div>';}).join(\"\"):\"no purchases yet\";\n      if(statusRoot)statusRoot.textContent=\"your signed-in account only \u00b7 purchases are made in YouTube Live chat\";\n    }catch(error){\n      if(catalogRoot)catalogRoot.innerHTML='<div class=\"shop-inventory\">'+esc(error.message||\"shop unavailable\")+'</div>';\n      if(balanceRoot)balanceRoot.textContent=\"Gems Shop\";if(inventoryRoot)inventoryRoot.textContent=\"\u2014\";if(historyRoot)historyRoot.textContent=\"\u2014\";\n    }\n  }\n  function openShop(){if(!modal)return;modal.classList.add(\"open\");modal.setAttribute(\"aria-hidden\",\"false\");loadShop();}\n  function closeShop(){if(!modal)return;modal.classList.remove(\"open\");modal.setAttribute(\"aria-hidden\",\"true\");}\n  if(openButton)openButton.addEventListener(\"click\",openShop);if(closeButton)closeButton.addEventListener(\"click\",closeShop);\n  if(modal)modal.addEventListener(\"click\",function(e){if(e.target===modal)closeShop();});document.addEventListener(\"keydown\",function(e){if(e.key===\"Escape\")closeShop();});\n})();";

// Dashboard client code.
const DASHBOARD_JS = "(function () {\n  // Temporary browser-side diagnostics: visible status proves whether this script runs.\n  var diagnosticUpdated = document.getElementById(\"updated\");\n  if (diagnosticUpdated) diagnosticUpdated.textContent = \"dashboard script running...\";\n  var REFRESH_MS =\n    30000;\n  var lastData = null;\n  var lastDataSignature = \"\";\n  var activeBoardMode = \"points\";\n  var searchTerm = \"\";\n  var previousRanks = {};\n  var previousPodiumRanks = {};\n  try {\n    previousPodiumRanks = JSON.parse(localStorage.getItem(\"topchat_prev_podium_ranks_v1\") || \"{}\") || {};\n  } catch (e) { previousPodiumRanks = {}; }\n  try {\n    previousRanks = JSON.parse(localStorage.getItem(\"topchat_prev_ranks\") || \"{}\") || {};\n  } catch (e) {\n    previousRanks = {};\n  }\n  function getTrendHtml(user) {\n    var movement = String(user.rankMovement || \"\");\n    if (movement !== \"up\" && movement !== \"down\") return \"\";\n    var up = movement === \"up\";\n    var icon = up\n      ? '<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"M7 17 17 7\"></path><path d=\"M7 7h10v10\"></path></svg>'\n      : '<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"M7 7 17 17\"></path><path d=\"M7 17h10V7\"></path></svg>';\n    var delta = Math.abs(Number(user.rankMovementDelta || 0));\n    var signedDelta = (up ? \"+\" : \"-\") + delta;\n    return '<span class=\"trend-pill ' + (up ? 'trend-up' : 'trend-down') + '\" title=\"rank movement today\"><span class=\"trend-arrow\">' + icon + '</span><b>' + signedDelta + '</b></span>';\n  }\n  function getChatMilestoneHtml(user) {\n    var chats = Number(user.chatCount || 0);\n    if (chats >= 20000) {\n      return '<span class=\"chat-milestone elite-20k\" title=\"20000+ chats\"><span class=\"milestone-sparkle\" aria-hidden=\"true\"><svg class=\"milestone-chat-icon\" viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"M21 11.5a8.5 8.5 0 0 1-8.5 8.5 8.4 8.4 0 0 1-4-.99L3 21l1.99-5.5A8.4 8.4 0 0 1 4 11.5 8.5 8.5 0 0 1 12.5 3h0A8.5 8.5 0 0 1 21 11.5Z\"/></svg><strong>20k+</strong></span></span>';\n    }\n    if (chats >= 10000) {\n      return '<span class=\"chat-milestone elite-10k\" title=\"10000+ chats\"><span class=\"milestone-sparkle\" aria-hidden=\"true\"><svg class=\"milestone-chat-icon\" viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"M21 11.5a8.5 8.5 0 0 1-8.5 8.5 8.4 8.4 0 0 1-4-.99L3 21l1.99-5.5A8.4 8.4 0 0 1 4 11.5 8.5 8.5 0 0 1 12.5 3h0A8.5 8.5 0 0 1 21 11.5Z\"/></svg><strong>10k+</strong></span></span>';\n    }\n    if (chats >= 5000) {\n      return '<span class=\"chat-milestone elite-5k\" title=\"5000+ chats\"><span class=\"milestone-sparkle\" aria-hidden=\"true\"><svg class=\"milestone-chat-icon\" viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"M21 11.5a8.5 8.5 0 0 1-8.5 8.5 8.4 8.4 0 0 1-4-.99L3 21l1.99-5.5A8.4 8.4 0 0 1 4 11.5 8.5 8.5 0 0 1 12.5 3h0A8.5 8.5 0 0 1 21 11.5Z\"/></svg><strong>5k+</strong></span></span>';\n    }\n    if (chats >= 1000) {\n      return '<span class=\"chat-milestone elite-1k\" title=\"1000+ chats\"><span class=\"milestone-sparkle\" aria-hidden=\"true\"><svg class=\"milestone-chat-icon\" viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"M21 11.5a8.5 8.5 0 0 1-8.5 8.5 8.4 8.4 0 0 1-4-.99L3 21l1.99-5.5A8.4 8.4 0 0 1 4 11.5 8.5 8.5 0 0 1 12.5 3h0A8.5 8.5 0 0 1 21 11.5Z\"/></svg><strong>1k+</strong></span></span>';\n    }\n    return \"\";\n  }\n  function getMilestoneBadgesHtml(user) {\n    var badges = [];\n    if (Array.isArray(user.achievements) && user.achievements.length > 0) {\n      var firstAch = typeof user.achievements[0] === \"string\" ? user.achievements[0] : (user.achievements[0].name || user.achievements[0].title || \"\");\n      var normalized = String(firstAch || \"\").trim().toLowerCase().replace(/[ _]+/g, \"-\");\n      if (firstAch && normalized !== \"first-chat\" && normalized !== \"firstchat\") {\n        badges.push('<span class=\"milestone-badge\" title=\"achievement\">' + escapeHtml(firstAch) + '</span>');\n      }\n    }\n    return badges.length ? '<span class=\"milestone-badges\">' + badges.join(\"\") + '</span>' : \"\";\n  }\n  function renderMvp(mvp) {\n    var root = document.getElementById(\"mvpContent\");\n    if (!root) return;\n    var card = document.getElementById(\"mvpCard\");\n    if (card) { card.style.display = \"flex\"; card.style.visibility = \"visible\"; }\n    if (!mvp || !mvp.username) {\n      root.innerHTML = '<span class=\"mvp-empty\">waiting for today\\'s top chatter...</span>';\n      return;\n    }\n    var avatar = mvp.profile_image_url || fallbackAvatar(mvp.username);\n    root.innerHTML = '<img src=\"' + escapeHtml(avatar) + '\" alt=\"\" onerror=\"this.style.display=&quot;none&quot;\">' +\n      '<span>' + escapeHtml(mvp.username) + '</span>' +\n      '<span class=\"mvp-count\">' + formatNumber(mvp.chat_count) + ' chats today</span>';\n  }\n  var seenActivityIds = Object.create(null);\n  var activityQueue = [];\n  var activityBootstrapQueue = [];\n  var activityBusy = false;\n  var activityBootstrapped = false;\n  var activityCycle = [];\n  var activityCycleIndex = 0;\n  function isCustomYoutubeEmojiMessage(message) {\n    return /:[a-z0-9_+-]+:/i.test(String(message || \"\"));\n  }\n  function activityMessageKey(m) {\n    return [m.username || \"\", m.message_text || \"\", m.published_at || \"\"].join(\"|\");\n  }\n  function popupPosition(popup) {\n    var margin = 12;\n    var rect = popup.getBoundingClientRect();\n    var width = Math.min(rect.width || popup.offsetWidth || 220, Math.max(1, window.innerWidth - margin * 2));\n    var height = rect.height || popup.offsetHeight || 40;\n    var maxX = Math.max(margin, window.innerWidth - width - margin);\n    var maxY = Math.max(margin, window.innerHeight - height - margin);\n    var x = margin + Math.random() * Math.max(0, maxX - margin);\n    var y = margin + Math.random() * Math.max(0, maxY - margin);\n    return {left:Math.round(x),top:Math.round(y)};\n  }\n  function showActivityPopup(m, done) {\n    var overlay = document.getElementById(\"liveActivityOverlay\");\n    if (!overlay) { done(); return; }\n    var popup = document.createElement(\"div\");\n    var directions = [\"enter-left\",\"enter-right\",\"enter-top\",\"enter-bottom\"];\n    popup.className = \"live-activity-popup \" + directions[Math.floor(Math.random() * directions.length)];\n    var avatar = m.profile_image_url || fallbackAvatar(m.username);\n    var img = document.createElement(\"img\"); img.className = \"live-activity-avatar\"; img.alt = \"\"; img.src = avatar;\n    img.addEventListener(\"error\",function(){img.src=fallbackAvatar(m.username);},{once:true});\n    var user = document.createElement(\"span\"); user.className = \"live-activity-user\"; user.textContent = \"@\" + (m.username || \"viewer\");\n    var message = document.createElement(\"span\"); message.className = \"live-activity-message\"; message.textContent = m.message_text || \"\";\n    popup.appendChild(img); popup.appendChild(user); popup.appendChild(message); overlay.appendChild(popup);\n    var pos = popupPosition(popup);\n    popup.style.left = pos.left + \"px\"; popup.style.top = pos.top + \"px\";\n    // Keep one popup on screen; finish the full dissolve before starting the next.\n    window.setTimeout(function(){\n      popup.classList.add(\"leaving\");\n      window.setTimeout(function(){\n        if (popup.parentNode) popup.parentNode.removeChild(popup);\n        done();\n      }, 1160);\n    }, 2700);\n  }\n  function pumpActivityQueue() {\n    if (activityBusy) return;\n    var next = null;\n    // Fresh messages always take the next available slot.\n    if (activityQueue.length) {\n      next = activityQueue.shift();\n    } else if (activityBootstrapQueue.length) {\n      next = activityBootstrapQueue.shift();\n    } else if (activityCycle.length) {\n      next = activityCycle[activityCycleIndex % activityCycle.length];\n      activityCycleIndex++;\n    }\n    if (!next) return;\n    activityBusy = true;\n    showActivityPopup(next, function(){activityBusy=false;pumpActivityQueue();});\n  }\n  function renderTicker(messages) {\n    var valid = (Array.isArray(messages) ? messages : []).filter(function(m){\n      return m && String(m.message_text || \"\").trim() && !isCustomYoutubeEmojiMessage(m.message_text);\n    });\n    if (!activityBootstrapped) {\n      activityCycle = valid.slice(-10);\n      activityCycleIndex = 0;\n      // Show the latest ten once in order, then repeat them continuously.\n      activityBootstrapQueue = activityCycle.slice();\n      valid.forEach(function(m){seenActivityIds[activityMessageKey(m)] = true;});\n      activityBootstrapped = true;\n    } else {\n      var freshMessages = [];\n      valid.forEach(function(m){\n        var key = activityMessageKey(m);\n        if (!seenActivityIds[key]) {\n          seenActivityIds[key] = true;\n          freshMessages.push(m);\n        }\n      });\n      if (freshMessages.length) activityQueue = activityQueue.concat(freshMessages);\n    }\n    var keys = Object.keys(seenActivityIds);\n    if (keys.length > 500) keys.slice(0,keys.length-300).forEach(function(k){delete seenActivityIds[k];});\n    pumpActivityQueue();\n  }\n  function escapeHtml(value) {\n    return String(\n      value == null\n        ? \"\"\n        : value\n    )\n      .replace(\n        /&/g,\n        \"&amp;\"\n      )\n      .replace(\n        /</g,\n        \"&lt;\"\n      )\n      .replace(\n        />/g,\n        \"&gt;\"\n      )\n      .replace(\n        /\"/g,\n        \"&quot;\"\n      )\n      .replace(\n        /'/g,\n        \"&#039;\"\n      );\n  }\n  function formatNumber(value) {\n    return Number(\n      value || 0\n    ).toLocaleString();\n  }\n  function formatDuration(\n    startTime\n  ) {\n    if (!startTime) {\n      return \"—\";\n    }\n    var start =\n      new Date(\n        startTime\n      ).getTime();\n    if (\n      !Number.isFinite(start)\n    ) {\n      return \"—\";\n    }\n    var diff =\n      Math.max(\n        0,\n        Date.now() - start\n      );\n    var totalMinutes =\n      Math.floor(\n        diff / 60000\n      );\n    var days =\n      Math.floor(\n        totalMinutes / 1440\n      );\n    var hours =\n      Math.floor(\n        (totalMinutes % 1440) /\n        60\n      );\n    var minutes =\n      totalMinutes % 60;\n    if (days > 0) {\n      return (\n        days +\n        \"d \" +\n        hours +\n        \"h\"\n      );\n    }\n    if (hours > 0) {\n      return (\n        hours +\n        \"h \" +\n        minutes +\n        \"m\"\n      );\n    }\n    return minutes + \"m\";\n  }\n  function formatUpdated(\n    value\n  ) {\n    if (!value) {\n      return \"updating...\";\n    }\n    var date =\n      new Date(value);\n    if (\n      !Number.isFinite(\n        date.getTime()\n      )\n    ) {\n      return \"updating...\";\n    }\n    return (\n      \"updated \" +\n      date.toLocaleTimeString(\n        \"en-IN\",\n        {\n          timeZone:\n            \"Asia/Kolkata\",\n          hour:\n            \"2-digit\",\n          minute:\n            \"2-digit\",\n          hour12:\n            true\n        }\n      )\n    );\n  }\n  function fallbackAvatar(\n    username\n  ) {\n    var text =\n      String(\n        username || \"?\"\n      )\n        .trim()\n        .charAt(0)\n        .toUpperCase();\n    return (\n      \"data:image/svg+xml;charset=UTF-8,\" +\n      encodeURIComponent(\n        '<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"100\" height=\"100\">' +\n        '<rect width=\"100\" height=\"100\" rx=\"20\" fill=\"#151821\"/>' +\n        '<text x=\"50\" y=\"57\" text-anchor=\"middle\" fill=\"#8f96a8\" font-size=\"38\" font-family=\"Arial\">' +\n        text +\n        \"</text>\" +\n        \"</svg>\"\n      )\n    );\n  }\n\n  function gemCollectorField() {\n    var crystal = '<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><defs><linearGradient id=\"gemBody\" x1=\"0\" y1=\"0\" x2=\"1\" y2=\"1\"><stop offset=\"0\" stop-color=\"#f7ffff\"/><stop offset=\".38\" stop-color=\"#68e8f2\"/><stop offset=\"1\" stop-color=\"#5b55d8\"/></linearGradient><linearGradient id=\"gemSide\" x1=\"0\" y1=\"0\" x2=\"1\" y2=\"1\"><stop offset=\"0\" stop-color=\"#9cfaff\"/><stop offset=\"1\" stop-color=\"#34318f\"/></linearGradient></defs><path d=\"M7 2.5h10l5 6.2L12 22 2 8.7z\" fill=\"url(#gemBody)\" stroke=\"#eaffff\" stroke-width=\".8\" stroke-linejoin=\"round\"/><path d=\"M7 2.5 12 8.7 2 8.7z\" fill=\"#fff\" fill-opacity=\".88\"/><path d=\"M7 2.5h10l-5 6.2z\" fill=\"#a9fbff\" fill-opacity=\".9\"/><path d=\"M17 2.5 22 8.7 12 22 12 8.7z\" fill=\"url(#gemSide)\"/><path d=\"M2 8.7h20L12 22z\" fill=\"#42c9e7\" fill-opacity=\".35\"/><path d=\"M12 8.7 12 22 2 8.7z\" fill=\"#fff\" fill-opacity=\".3\"/><path d=\"m7 2.5 5 6.2 5-6.2M2 8.7h20\" fill=\"none\" stroke=\"#fff\" stroke-opacity=\".82\" stroke-width=\".65\"/></svg>';;\n    return '<span class=\"gem-field\" aria-hidden=\"true\">' +\n      '<span class=\"gem-crystal gem-crystal-a\">' + crystal + '</span>' +\n      '<span class=\"gem-crystal gem-crystal-b\">' + crystal + '</span>' +\n      '<span class=\"gem-crystal gem-crystal-c\">' + crystal + '</span>' +\n      '<span class=\"gem-crystal gem-crystal-d\">' + crystal + '</span>' +\n      '<span class=\"gem-crystal gem-crystal-e\">' + crystal + '</span>' +\n      '<span class=\"gem-crystal gem-crystal-f\">' + crystal + '</span>' +\n      '</span>';\n  }\n  function renderUsers(users) {\n    users = (users || []).slice();\n    if (activeBoardMode === \"gems\") users.sort(function(a,b){return (b.gems||0)-(a.gems||0);});\n    else if (activeBoardMode === \"xp\") users.sort(function(a,b){return (b.xp||0)-(a.xp||0);});\n    else if (activeBoardMode === \"level\") users.sort(function(a,b){return (b.level||0)-(a.level||0);});\n    else if (activeBoardMode === \"mods\") users = users.filter(function(u){return !!u.isModerator;});\n    else users.sort(function(a,b){return (b.chatPoints||0)-(a.chatPoints||0);});\n    if (searchTerm) users = users.filter(function(u){return String(u.username||\"\").toLowerCase().includes(searchTerm);});\n    var container = document.getElementById(\"userList\");\n    if (!container) return;\n    var renderLimit = Math.max(50, Number(container.dataset.renderLimit || 50));\n    var visibleUsers = users.slice(0, renderLimit);\n    if (\n      !users ||\n      !users.length\n    ) {\n      container.innerHTML =\n        '<div class=\"empty\">' +\n        \"no chatters yet\" +\n        \"</div>\";\n      return;\n    }\n    var html = \"\";\n    visibleUsers.forEach(\n      function (user, displayIndex) {\n        var rank = activeBoardMode === \"points\" ? (Number(user.rank) || (displayIndex + 1)) : (displayIndex + 1);\n        var isTop8 =\n          !!user.isTop8;\n        var isMod =\n          !!user.isModerator;\n        var isManagingMod = !!user.isManagingModerator;\n        var shopInventory = user.shopInventory && typeof user.shopInventory === \"object\" ? user.shopInventory : {};\n        var classes =\n          \"user-row\";\n        if (shopInventory.chat_highlight) classes += \" shop-highlighted\";\n        if (isTop8) {\n          classes +=\n            \" top8\";\n        }\n        if (isMod) {\n          classes +=\n            \" mod\";\n        }\n        var avatar =\n          user.profileImageUrl ||\n          fallbackAvatar(\n            user.username\n          );\n        var modIcon =\n          \"\";\n        if (isManagingMod) {\n          modIcon = '<span class=\"mod-icon premium-mod-icon managing-mod-icon\" title=\"managing moderator\" aria-label=\"managing moderator\"><svg viewBox=\"0 0 24 24\"><path d=\"m3 18 2-11 5 5 2-8 2 8 5-5 2 11H3Z\"/><path d=\"M4 21h16\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linecap=\"round\"/></svg></span>';\n        } else if (isMod) {\n          modIcon = '<span class=\"mod-icon premium-mod-icon\" title=\"moderator\" aria-label=\"moderator\"><svg viewBox=\"0 0 24 24\"><path d=\"M12 2 20 5v6c0 5-3.4 8.7-8 11-4.6-2.3-8-6-8-11V5z\"/><path d=\"m8.5 12 2.2 2.2 4.8-5\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.8\"/></svg></span>';\n        }\n                var moderatorLabels = \"\";\n        if (isMod && user.moderatorGivenBy) {\n          moderatorLabels += '<div class=\"given-by\">give by: ' + escapeHtml(user.moderatorGivenBy) + '</div>';\n        }\n        if (Array.isArray(user.moderatorGaveTo) && user.moderatorGaveTo.length) {\n          var uniqueGaveTo = [];\n          var seenGaveTo = {};\n          user.moderatorGaveTo.forEach(function (name) {\n            var cleanName = String(name || \"\").trim().replace(/^@+/, \"\");\n            var key = cleanName.toLowerCase();\n            if (cleanName && !seenGaveTo[key]) {\n              seenGaveTo[key] = true;\n              uniqueGaveTo.push(cleanName);\n            }\n          });\n          if (uniqueGaveTo.length) {\n            moderatorLabels += '<div class=\"gave-to\">gave to: ' + uniqueGaveTo.map(escapeHtml).join(\", \") + '</div>';\n          }\n        }\n        html +=\n          '<div class=\"' +\n          classes +\n          '\" data-user=\"' + escapeHtml(user.username) + '\" data-rank=\"' + rank + '\">' +\n          (shopInventory.special_title ? gemCollectorField() : '') +\n          '<div class=\"rank rank-stack\">' +\n          '<span class=\"rank-mode-icon\" aria-hidden=\"true\">' + (activeBoardMode === \"gems\" ? \"◈\" : activeBoardMode === \"xp\" ? \"ϟ\" : activeBoardMode === \"level\" ? \"♛\" : activeBoardMode === \"mods\" ? \"⛨\" : \"⟡\") + '</span>' +\n          '<span class=\"rank-number\">#' + rank + '</span>' +\n          \"</div>\" +\n          '<div class=\"avatar-wrap\">' +\n          '<img ' +\n          'class=\"avatar\" ' +\n          'src=\"' +\n          escapeHtml(\n            avatar\n          ) +\n          '\" ' +\n          'alt=\"\" ' +\n          'loading=\"lazy\" ' +\n          \">\" +\n          modIcon +\n          \"</div>\" +\n          '<div class=\"user-info\">' +\n          '<div class=\"username\">' +\n          '<span class=\"username-text' + (shopInventory.name_color ? ' shop-name-colored' : '') + '\">' +\n          escapeHtml(\n            user.username\n          ) +\n          \"</span>\" +\n          (shopInventory.vip_badge ? '<span class=\"shop-vip-badge\">VIP</span>' : '') +\n          (shopInventory.special_title ? '' : '') +\n          '<span class=\"username-spacer\"></span>' +\n          getTrendHtml(user) +\n          \"</div>\" +\n          moderatorLabels +\n          '<div class=\"level-progress\" title=\"level progress\"><span style=\"width:' +\n          Math.max(0, Math.min(100, (Number(user.xp || 0) % 10) * 10)) +\n          '%\"></span></div>' +\n          \"</div>\" +\n          '<div class=\"chat-count\">' +\n          '<div class=\"chat-number\">' + getChatMilestoneHtml(user) + getMilestoneBadgesHtml(user) + '<span class=\"metric-icon\" aria-hidden=\"true\">' + (activeBoardMode === \"gems\" ? \"◆\" : activeBoardMode === \"xp\" ? \"✦\" : activeBoardMode === \"level\" ? \"▰\" : activeBoardMode === \"mods\" ? \"♛\" : '<svg class=\"points-chat-icon\" viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"M4 5h16a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2h-8l-5 3v-3H4a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2Z\"/><path d=\"M7 10h.01M12 10h.01M17 10h.01\"/></svg>') + '</span>' +\n          formatNumber(\n            activeBoardMode === \"gems\" ? user.gems :\n            activeBoardMode === \"xp\" ? user.xp :\n            activeBoardMode === \"level\" ? user.level :\n            activeBoardMode === \"mods\" ? (user.isModerator ? 1 : 0) :\n            user.chatPoints\n          ) +\n          \"</div>\" +\n          '<div class=\"chat-label\">' +\n          (activeBoardMode === \"gems\" ? \"gems\" : activeBoardMode === \"xp\" ? \"xp\" : activeBoardMode === \"level\" ? \"level\" : activeBoardMode === \"mods\" ? \"moderator\" : \"points\") +\n          \"</div>\" +\n          \"</div>\" +\n          \"</div>\";\n      }\n    );\n    if (visibleUsers.length < users.length) html += '<button type=\"button\" class=\"load-more-rows\" id=\"loadMoreRows\">load 50 more · ' + (users.length - visibleUsers.length) + ' remaining</button>';\n    var previousRows = {};\n    container.querySelectorAll(\".user-row[data-user]\").forEach(function(row) {\n      var key = String(row.getAttribute(\"data-user\") || \"\").toLowerCase(), rect = row.getBoundingClientRect();\n      previousRows[key] = {top:rect.top,rank:Number(row.getAttribute(\"data-rank\") || 0),visible:rect.bottom > 0 && rect.top < window.innerHeight};\n    });\n    container.innerHTML = html;\n    var reducedMotion = window.matchMedia && window.matchMedia(\"(prefers-reduced-motion: reduce)\").matches;\n    container.querySelectorAll(\".user-row[data-user]\").forEach(function(row) {\n      var key = String(row.getAttribute(\"data-user\") || \"\").toLowerCase(), old = previousRows[key], rect = row.getBoundingClientRect();\n      var visible = rect.bottom > 0 && rect.top < window.innerHeight, rank = Number(row.getAttribute(\"data-rank\") || 0);\n      if (!reducedMotion && old && old.visible && visible && old.rank !== rank && typeof row.animate === \"function\") {\n        var deltaY = old.top - rect.top;\n        if (Math.abs(deltaY) > 2) row.animate([{transform:\"translateY(\" + deltaY + \"px)\"},{transform:\"translateY(0)\"}],{duration:260,easing:\"cubic-bezier(.2,.8,.2,1)\"});\n      }\n    });\n    container.querySelectorAll(\"img.avatar\").forEach(function(img) {\n      img.addEventListener(\"error\", function() { var row=img.closest(\".user-row\"), label=row&&row.querySelector(\".username-text\"); img.src=fallbackAvatar(label?label.textContent:\"?\"); }, {once:true});\n    });\n    container.querySelectorAll(\".user-row\").forEach(function(row) {\n      row.addEventListener(\"click\", function() {\n        var key=String(row.getAttribute(\"data-user\")||\"\").toLowerCase();\n        var user=visibleUsers.find(function(item){return String(item.username||\"\").toLowerCase()===key;});\n        if(user) openProfile(user);\n      });\n    });\n    var moreButton=document.getElementById(\"loadMoreRows\");\n    if(moreButton) {\n      var appendNextBatch=function(){container.dataset.renderLimit=String(renderLimit+50);renderUsers(lastData&&lastData.users||[]);};\n      moreButton.addEventListener(\"click\",appendNextBatch);\n      if(window.IntersectionObserver){\n        if(container._moreObserver) container._moreObserver.disconnect();\n        container._moreObserver=new IntersectionObserver(function(entries){if(entries.some(function(entry){return entry.isIntersecting;})){container._moreObserver.disconnect();appendNextBatch();}},{rootMargin:\"180px 0px\"});\n        container._moreObserver.observe(moreButton);\n      }\n    }\n    if(window.IntersectionObserver){\n      if(container._rowObserver) container._rowObserver.disconnect();\n      container._rowObserver=new IntersectionObserver(function(entries){entries.forEach(function(entry){entry.target.classList.toggle(\"row-offscreen\",!entry.isIntersecting);});},{rootMargin:\"80px 0px\"});\n      container.querySelectorAll(\".user-row\").forEach(function(row){container._rowObserver.observe(row);});\n    }\n  }\n  function renderPodium(users) {\n    var metric = activeBoardMode === \"gems\" ? \"gems\" :\n      activeBoardMode === \"xp\" ? \"xp\" :\n      activeBoardMode === \"level\" ? \"level\" : \"chatPoints\";\n    var metricLabel = activeBoardMode === \"gems\" ? \"gems\" :\n      activeBoardMode === \"xp\" ? \"xp\" :\n      activeBoardMode === \"level\" ? \"level\" : \"chat points\";\n    var heading = document.querySelector(\".podium-heading\");\n    if (heading) heading.textContent = \"top 3 \" + (metric === \"chatPoints\" ? \"chatters\" : metricLabel);\n    var top = (users || []).slice().sort(function(a,b){\n      return (Number(b[metric]) || 0) - (Number(a[metric]) || 0);\n    }).slice(0,3);\n    var root = document.getElementById(\"topPodium\");\n    if (!root) return;\n    if (!top.length) { root.innerHTML = '<div class=\"empty\">no chatters yet</div>'; return; }\n    var podiumPrevious = previousPodiumRanks[activeBoardMode] || {};\n    var podiumNext = {};\n    var classes = [\"first\",\"second\",\"third\"];\n    var labels = [\"1st\",\"2nd\",\"3rd\"];\n    var crownSvg = '<div class=\"podium-crown\" aria-hidden=\"true\"><svg viewBox=\"0 0 24 24\" width=\"28\" height=\"22\" fill=\"#ffd15c\" stroke=\"#f59e0b\" stroke-width=\"1.5\" stroke-linejoin=\"round\"><path d=\"M2 18L4 7l5.5 4.5L12 4l2.5 7.5L20 7l2 11H2z\"/><rect x=\"3\" y=\"19\" width=\"18\" height=\"2.2\" rx=\"1\" fill=\"#fbbf24\"/></svg></div>';\n    root.innerHTML = top.map(function(user,index){\n      var key = String(user.username || \"\").toLowerCase();\n      var currentRank = index + 1;\n      var previousRank = Number(podiumPrevious[key] || 0);\n      var delta = previousRank ? previousRank - currentRank : 0;\n      var trend = \"\";\n      if (delta) {\n        var movedUp = delta > 0;\n        var icon = movedUp\n          ? '<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"M12 19V5M5 12l7-7 7 7\"/></svg>'\n          : '<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"M12 5v14m7-7-7 7-7-7\"/></svg>';\n        trend = '<span class=\"trend-pill ' + (movedUp ? \"trend-up\" : \"trend-down\") + '\" title=\"podium rank movement\"><span class=\"trend-arrow\">' + icon + '</span><b>' + (movedUp ? \"+\" : \"-\") + Math.abs(delta) + '</b></span>';\n      }\n      if (key) podiumNext[key] = currentRank;\n      var avatarUrl = escapeHtml(user.profileImageUrl || fallbackAvatar(user.username));\n      return '<div class=\"podium-card '+classes[index]+'\" data-user=\"'+escapeHtml(user.username)+'\">' +\n        '<img class=\"podium-bg\" src=\"'+avatarUrl+'\" alt=\"\" aria-hidden=\"true\" loading=\"lazy\">' +\n        '<div class=\"podium-glass\"></div>' +\n        (index === 0 ? crownSvg : '') +\n        '<div class=\"podium-rank\">'+labels[index]+trend+'</div>' +\n        '<img class=\"podium-avatar\" src=\"'+avatarUrl+'\" alt=\"\" loading=\"lazy\">' +\n        '<span class=\"podium-name\">'+escapeHtml(user.username)+'</span>' +\n        '<div class=\"podium-points\">'+formatNumber(user[metric])+'</div><div class=\"podium-label\">'+metricLabel+'</div></div>';\n    }).join(\"\");\n    root.querySelectorAll(\".podium-card\").forEach(function(card,index){\n      card.addEventListener(\"click\",function(){ if(top[index]) openProfile(top[index]); });\n      var img=card.querySelector(\".podium-avatar\"); var bg=card.querySelector(\".podium-bg\"); img.addEventListener(\"error\",function(){img.src=fallbackAvatar(top[index].username); if(bg) bg.src=img.src;},{once:true});\n    });\n    previousPodiumRanks[activeBoardMode] = podiumNext;\n    try { localStorage.setItem(\"topchat_prev_podium_ranks_v1\", JSON.stringify(previousPodiumRanks)); } catch (e) {}\n  }\n  function profileIcon(name) {\n    var paths = {\n      points:'<path d=\"M4 5h16a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2h-8l-5 3v-3H4a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2Z\"/><path d=\"M7 10h.01M12 10h.01M17 10h.01\"/>',\n      chats:'<path d=\"M4 5h12a2 2 0 0 1 2 2v7a2 2 0 0 1-2 2H9l-5 3v-3a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2Z\"/><path d=\"M9 19h8l4 2v-3a2 2 0 0 0 1-2v-5a2 2 0 0 0-2-2h-2\"/>',\n      gems:'<path d=\"m6 3-4 6 10 12L22 9l-4-6H6Z\"/><path d=\"m2 9 20 0M6 3l3 6 3 12 3-12 3-6\"/>',\n      xp:'<path d=\"m13 2-9 12h7l-1 8 10-13h-7l0-7Z\"/>',\n      level:'<path d=\"m12 3 9 5-9 5-9-5 9-5Z\"/><path d=\"m3 12 9 5 9-5M3 16l9 5 9-5\"/>',\n      games:'<path d=\"M6 8h12a4 4 0 0 1 3.8 5l-1.2 4a2 2 0 0 1-3.3 1l-3-2H9l-3 2a2 2 0 0 1-3.3-1l-1.2-4A4 4 0 0 1 6 8Z\"/><path d=\"M7 11v4M5 13h4M16 12h.01M19 14h.01\"/>',\n      trophy:'<path d=\"M8 4h8v5a4 4 0 0 1-8 0V4Z\"/><path d=\"M8 6H4v2a4 4 0 0 0 4 4M16 6h4v2a4 4 0 0 1-4 4M12 13v5M8 21h8M9 18h6\"/>',\n      flame:'<path d=\"M12 22c4 0 7-3 7-7 0-3-2-5-4-7 0 3-1 4-2 4 0-5-3-8-5-10 0 5-4 8-4 13 0 4 3 7 8 7Z\"/>',\n      message:'<path d=\"M4 5h16a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2h-8l-5 3v-3H4a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2Z\"/><path d=\"M7 10h.01M12 10h.01M17 10h.01\"/>',\n      shield:'<path d=\"m12 2 8 3v6c0 5-3.4 8.7-8 11-4.6-2.3-8-6-8-11V5l8-3Z\"/><path d=\"m8.5 12 2.2 2.2 4.8-5\"/>',\n      chart:'<path d=\"M4 20V13M10 20V8M16 20V4M22 20H2\"/>',\n      user:'<circle cx=\"12\" cy=\"8\" r=\"4\"/><path d=\"M4 21a8 8 0 0 1 16 0\"/>'\n    };\n    return '<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\">' + (paths[name] || paths.user) + '</svg>';\n  }\n  function openProfile(user, preserveCommentDraft) {\n    var modal = document.getElementById(\"profileModal\");\n    var commentDraft = null;\n    if (preserveCommentDraft) {\n      var existingCommentInput = document.getElementById(\"profileCommentInput\");\n      if (existingCommentInput) commentDraft = {value:existingCommentInput.value, start:existingCommentInput.selectionStart, end:existingCommentInput.selectionEnd, focused:document.activeElement === existingCommentInput};\n    }\n    if (modal) modal.dataset.channelId = String(user.channelId || \"\");\n    var inventory = user.shopInventory && typeof user.shopInventory === \"object\" ? user.shopInventory : {};\n    var profileCard = document.querySelector(\"#profileModal .profile-card\");\n    var profileName = document.getElementById(\"profileName\");\n    var profileBadges = document.getElementById(\"profileShopBadges\");\n    var vipCrown = document.getElementById(\"profileVipCrown\");\n    document.getElementById(\"profileAvatar\").src = user.profileImageUrl || fallbackAvatar(user.username);\n    var profileCoverImage = document.getElementById(\"profileCoverImage\");\n    if (profileCoverImage) profileCoverImage.src = user.profileImageUrl || fallbackAvatar(user.username);\n    var profileAvatarWrap = document.querySelector(\"#profileModal .profile-avatar-wrap\");\n    if (profileAvatarWrap) {\n      var levelProgress = Math.max(0, Math.min(100, (Number(user.xp || 0) % 10) * 10));\n      profileAvatarWrap.style.setProperty(\"--level-progress\", levelProgress + \"%\");\n      profileAvatarWrap.setAttribute(\"aria-label\", \"level \" + (Number(user.level) || 1) + \", \" + levelProgress + \"% to next level\");\n      var oldGemOrbit = profileAvatarWrap.querySelector(\".gem-orbit\");\n      if (oldGemOrbit) oldGemOrbit.remove();\n    }\n    if (profileCard) {\n      var oldGemField = profileCard.querySelector(\":scope > .gem-field\");\n      if (oldGemField) oldGemField.remove();\n      if (inventory.special_title) profileCard.insertAdjacentHTML(\"afterbegin\", gemCollectorField());\n    }\n    profileName.textContent = user.username || \"viewer\";\n    profileName.classList.toggle(\"profile-name-colored\", !!inventory.name_color);\n    if (profileCard) profileCard.classList.toggle(\"profile-shop-highlighted\", !!inventory.chat_highlight);\n    if (vipCrown) vipCrown.style.display = inventory.vip_badge ? \"grid\" : \"none\";\n    if (profileBadges) {\n      var badges = [];\n      if (inventory.vip_badge) badges.push('<span class=\"profile-shop-badge profile-vip-badge\">♛ VIP</span>');\n      if (inventory.special_title) badges.push('<span class=\"profile-shop-badge profile-title-badge\">✦ TITLE</span>');\n      \n      if (inventory.name_color) badges.push('<span class=\"profile-shop-badge profile-color-badge\">✧ GOLD NAME</span>');\n      if (inventory.chat_highlight) badges.push('<span class=\"profile-shop-badge profile-highlight-badge\">◈ HIGHLIGHT</span>');\n      profileBadges.innerHTML = badges.join(\"\");\n      profileBadges.style.display = badges.length ? \"flex\" : \"none\";\n    }\n    document.getElementById(\"profileRank\").textContent = \"rank #\" + user.rank;\n    document.getElementById(\"profileCrown\").style.display = Number(user.rank) === 1 ? \"block\" : \"none\";\n    document.getElementById(\"profileRole\").innerHTML = profileIcon(user.isModerator ? \"shield\" : \"user\") + '<span>' + (user.isModerator ? \"Moderator\" : \"Viewer\") + '</span>';\n    var items = [\n      [\"chat points\", user.chatPoints, \"points\"], [\"total chats\", user.chatCount, \"chats\"],\n      [\"gems\", user.gems, \"gems\"], [\"xp\", user.xp, \"xp\"], [\"level\", user.level, \"level\"],\n      [\"games / wins\", user.gamesPlayed, \"games\"]\n    ];\n    document.getElementById(\"profileStats\").innerHTML = items.map(function(item) {\n      return '<div class=\"profile-stat\"><span class=\"profile-stat-icon\">' + profileIcon(item[2]) + '</span><div class=\"profile-stat-copy\"><small>' + escapeHtml(item[0]) + '</small><strong>' + formatNumber(item[1]) + '</strong></div></div>';\n    }).join(\"\");\n    var achievementNames = (user.achievements || []).map(function(a){return typeof a === \"string\" ? a : (a.name || a.title || \"achievement\");});\n    var gameStats = user.gameStats && typeof user.gameStats === \"object\" ? user.gameStats : {};\n    var gameText = Object.keys(gameStats).length\n      ? Object.keys(gameStats).map(function(key){return escapeHtml(key)+\": \"+escapeHtml(gameStats[key]);}).join(\" · \")\n      : \"no separate game breakdown is stored yet\";\n    document.getElementById(\"profileAchievements\").innerHTML =\n      '<div class=\"profile-section\"><div class=\"profile-section-head\">' + profileIcon(\"trophy\") + '<span>Achievements</span><span class=\"profile-empty\">' + escapeHtml(achievementNames.length ? achievementNames.length + \" unlocked\" : \"None recorded\") + '</span></div>' +\n      '<div class=\"profile-detail-grid\"><div class=\"profile-detail\">' + profileIcon(\"games\") + '<div><span>Games / Wins</span><strong>' + formatNumber(user.gamesPlayed) + '</strong></div></div>' +\n      '<div class=\"profile-detail\">' + profileIcon(\"flame\") + '<div><span>Daily Streak</span><strong>' + formatNumber(user.streak) + '</strong></div></div>' +\n      '<div class=\"profile-detail\">' + profileIcon(\"message\") + '<div><span>Emlee Messages</span><strong>' + formatNumber(user.emleeMessages) + '</strong></div></div></div></div>';\n    document.getElementById(\"profileFooter\").innerHTML =\n      '<div class=\"profile-footer-item\">' + profileIcon(\"shield\") + '<div><small>Moderator Status</small><strong>' + (user.isModerator ? \"Moderator\" : \"Viewer\") + '</strong></div></div>' +\n      '<div class=\"profile-footer-item\">' + profileIcon(\"chart\") + '<div><small>Game Wins Breakdown</small><strong>' + gameText + '</strong></div></div>' +\n      (currentViewerAuthenticated && currentViewerProfile && String(currentViewerProfile.channelId || \"\") === String(user.channelId || \"\") ? '<button id=\"profileLogout\" class=\"viewer-login profile-logout\" type=\"button\">Log out</button>' : '');\n    document.getElementById(\"profileModal\").classList.add(\"open\");\n    loadProfileInteractions(user, commentDraft);\n  }\n  async function loadProfileInteractions(user, commentDraft) {\n    var root = document.getElementById(\"profileInteractions\");\n    if (!root) return;\n    var channelId = String(user.channelId || \"\");\n    var currentViewerChannelId = currentViewerProfile && currentViewerProfile.channelId ? String(currentViewerProfile.channelId) : null;\n    if (!channelId) {\n      root.innerHTML = '<section class=\"profile-panel\"><div class=\"profile-panel-title\">community</div><p class=\"profile-muted\">likes and comments are unavailable for this profile</p></section>';\n      return;\n    }\n    if (!commentDraft) root.innerHTML = '<section class=\"profile-panel\"><div class=\"profile-panel-title\">community</div><p class=\"profile-muted\">loading...</p></section>';\n    try {\n      var response = await fetch(\"/api/profile/interactions?channelId=\" + encodeURIComponent(channelId), {credentials:\"same-origin\",cache:\"no-store\"});\n      var data = await response.json().catch(function(){return {};});\n      if (!response.ok) throw new Error(data.error || \"could not load profile activity\");\n      var canInteract = currentViewerAuthenticated && currentViewerChannelId && currentViewerChannelId !== channelId;\n      var comments = Array.isArray(data.comments) ? data.comments : [];\n      root.innerHTML =\n        '<section class=\"profile-panel\"><div class=\"profile-panel-heading\"><div><div class=\"profile-panel-title\">community</div><div class=\"profile-muted\">leave a little love</div></div>' +\n        '<button type=\"button\" id=\"profileLikeButton\" class=\"profile-like-button\"' + (canInteract ? '' : ' disabled') + '>' + (data.liked ? '♥ liked' : '♡ like') + ' <b>' + Number(data.likeCount || 0) + '</b></button></div>' +\n        (canInteract ? '<form id=\"profileCommentForm\" class=\"profile-comment-form\"><input id=\"profileCommentInput\" maxlength=\"400\" placeholder=\"write a comment...\" autocomplete=\"off\"><button type=\"submit\">post</button></form>' :\n          '<p class=\"profile-muted profile-signin-hint\">' + (currentViewerAuthenticated ? 'this is your profile' : 'sign in with YouTube to like and comment') + '</p>') +\n        '<div class=\"profile-comments\">' + (comments.length ? comments.map(function(comment) {\n          var own = currentViewerChannelId && comment.viewer_channel_id === currentViewerChannelId;\n          var date = new Date(Number(comment.created_at || 0));\n          var dateLabel = isNaN(date.getTime()) ? '' : date.toLocaleDateString();\n          return '<article class=\"profile-comment\"><div class=\"profile-comment-body\"><div class=\"profile-comment-meta\"><strong>' + escapeHtml(comment.viewer_username) + '</strong><span>' + escapeHtml(dateLabel) + '</span></div><p>' + escapeHtml(comment.comment_text) + '</p></div>' + (own ? '<button type=\"button\" class=\"profile-comment-delete\" data-comment-id=\"' + Number(comment.id) + '\" aria-label=\"delete your comment\">×</button>' : '') + '</article>';\n        }).join('') : '<p class=\"profile-muted profile-no-comments\">no comments yet</p>') + '</div></section>';\n      if (commentDraft) {\n        var restoredCommentInput = document.getElementById(\"profileCommentInput\");\n        if (restoredCommentInput) {\n          restoredCommentInput.value = commentDraft.value || \"\";\n          if (commentDraft.start != null && commentDraft.end != null) restoredCommentInput.setSelectionRange(commentDraft.start, commentDraft.end);\n          if (commentDraft.focused) restoredCommentInput.focus();\n        }\n      }\n      var likeButton = document.getElementById(\"profileLikeButton\");\n      if (likeButton) likeButton.addEventListener(\"click\", async function() {\n        likeButton.disabled = true;\n        try {\n          var result = await fetch(\"/api/profile/like\", {method:\"POST\",credentials:\"same-origin\",headers:{\"content-type\":\"application/json\"},body:JSON.stringify({channelId:channelId,liked:!data.liked}),cache:\"no-store\"});\n          var payload = await result.json().catch(function(){return {};});\n          if (!result.ok) throw new Error(payload.error || \"like failed\");\n          await loadProfileInteractions(user);\n        } catch(error) { window.alert(error.message || \"like failed\"); likeButton.disabled = false; }\n      });\n      var form = document.getElementById(\"profileCommentForm\");\n      if (form) form.addEventListener(\"submit\", async function(event) {\n        event.preventDefault();\n        var input = document.getElementById(\"profileCommentInput\");\n        var comment = String(input.value || \"\").trim();\n        if (!comment) return;\n        var submit = form.querySelector(\"button\");\n        submit.disabled = true;\n        try {\n          var result = await fetch(\"/api/profile/comments\", {method:\"POST\",credentials:\"same-origin\",headers:{\"content-type\":\"application/json\"},body:JSON.stringify({channelId:channelId,comment:comment}),cache:\"no-store\"});\n          var payload = await result.json().catch(function(){return {};});\n          if (!result.ok) throw new Error(payload.error || \"comment failed\");\n          await loadProfileInteractions(user);\n        } catch(error) { window.alert(error.message || \"comment failed\"); submit.disabled = false; }\n      });\n      root.querySelectorAll(\".profile-comment-delete\").forEach(function(button) {\n        button.addEventListener(\"click\", async function() {\n          if (!window.confirm(\"delete your comment?\")) return;\n          button.disabled = true;\n          try {\n            var result = await fetch(\"/api/profile/comments/\" + encodeURIComponent(button.getAttribute(\"data-comment-id\")), {method:\"DELETE\",credentials:\"same-origin\",cache:\"no-store\"});\n            var payload = await result.json().catch(function(){return {};});\n            if (!result.ok || !payload.deleted) throw new Error(payload.error || \"delete failed\");\n            await loadProfileInteractions(user);\n          } catch(error) { window.alert(error.message || \"delete failed\"); button.disabled = false; }\n        });\n      });\n    } catch(error) {\n      root.innerHTML = '<section class=\"profile-panel\"><div class=\"profile-panel-title\">community</div><p class=\"profile-muted\">' + escapeHtml(error.message || \"unable to load\") + '</p></section>';\n    }\n  }\n  function render(data) {\n    var nextSignature=JSON.stringify(data,function(key,value){return key===\"updatedAt\"?undefined:value;});\n    if(nextSignature===lastDataSignature) return;\n    lastDataSignature=nextSignature;\n    lastData=data;\n    if (Array.isArray(data.users)) {\n      if (currentViewerAuthenticated && currentViewerProfile) {\n        var freshViewerProfile = data.users.find(function(item) { return String(item.channelId || \"\") === String(currentViewerProfile.channelId || \"\"); });\n        if (freshViewerProfile) {\n          currentViewerProfile = freshViewerProfile;\n          if (viewerLoginLabel) viewerLoginLabel.textContent = freshViewerProfile.username || \"account\";\n        }\n      }\n      var profileModal = document.getElementById(\"profileModal\");\n      if (profileModal && profileModal.classList.contains(\"open\")) {\n        var openProfileChannelId = String(profileModal.dataset.channelId || \"\");\n        if (openProfileChannelId) {\n          var freshOpenProfile = data.users.find(function(item) { return String(item.channelId || \"\") === openProfileChannelId; });\n          if (freshOpenProfile) openProfile(freshOpenProfile, true);\n        }\n      }\n    }\n    // Render only elements that remain in the simplified dashboard.\n    document.getElementById(\n      \"watching\"\n    ).textContent =\n      formatNumber(\n        data.concurrentViewers\n      );\n    document.getElementById(\n      \"chatters\"\n    ).textContent =\n      formatNumber(\n        data.chatters\n      );\n    document.getElementById(\n      \"duration\"\n    ).textContent =\n      formatDuration(\n        data.actualStartTime\n      );\n    document.getElementById(\n      \"streamTitle\"\n    ).textContent =\n      data.title ||\n      \"no active stream\";\n    document.getElementById(\n      \"updated\"\n    ).textContent =\n      formatUpdated(\n        data.updatedAt\n      );\n    var badge =\n      document.getElementById(\n        \"liveBadge\"\n      );\n    var liveText =\n      document.getElementById(\n        \"liveText\"\n      );\n    if (data.live) {\n      badge.classList.add(\n        \"live\"\n      );\n      liveText.textContent =\n        \"live\";\n    } else {\n      badge.classList.remove(\n        \"live\"\n      );\n      liveText.textContent =\n        \"offline\";\n    }\n    renderTicker(data.recentMessages || []);\n    renderMvp(data.mvpOfTheDay);\n    renderPodium(data.users || []);\n    renderUsers(\n      data.users || []\n    );\n    var nextRanks = {};\n    (data.users || []).forEach(function(u, idx) {\n      var k = String(u.username || \"\").toLowerCase();\n      if (k) nextRanks[k] = idx + 1;\n    });\n    if (Object.keys(nextRanks).length) {\n      previousRanks = nextRanks;\n      try { localStorage.setItem(\"topchat_prev_ranks\", JSON.stringify(nextRanks)); } catch (e) {}\n    }\n  }\n  var loadInFlight=false;\n  async function load() {\n    if(loadInFlight) return;\n    loadInFlight=true;\n    try {\n      var loadStatus = document.getElementById(\"updated\");\n      if (loadStatus && !lastData) loadStatus.textContent = \"requesting live data...\";\n      var response = await fetch(\"/api/data?ts=\" + Date.now(), {\n        method: \"GET\",\n        cache: \"no-store\",\n        headers: { \"accept\": \"application/json\" }\n      });\n      if (!response.ok) {\n        throw new Error(\"data request failed (HTTP \" + response.status + \")\");\n      }\n      var data = await response.json();\n      if (!data || data.error) {\n        throw new Error(data && data.error ? data.error : \"empty data response\");\n      }\n      if (!Array.isArray(data.users)) {\n        throw new Error(\"data response is missing the users list\");\n      }\n      if (loadStatus) loadStatus.textContent = \"data received · rendering...\";\n      render(data);\n      if (loadStatus) loadStatus.textContent = formatUpdated(data.updatedAt);\n    } catch (error) {\n      console.error(\"Top Chat dashboard load failed:\", error);\n      var list = document.getElementById(\"userList\");\n      var updated = document.getElementById(\"updated\");\n      var streamTitle = document.getElementById(\"streamTitle\");\n      if (!lastData) {\n        if (list) list.innerHTML = '<div class=\"empty\">unable to load live data — refreshing…</div>';\n        if (updated) updated.textContent = \"load error: \" + String(error && error.message || error).slice(0, 90);\n        if (streamTitle) streamTitle.textContent = \"unable to connect · retrying\";\n      }\n    } finally {\n      loadInFlight=false;\n    }\n  }\n  // Password-free login using a short-lived code in the live YouTube chat.\n  var viewerLoginButton = document.getElementById(\"viewerLogin\");\n  var viewerLoginLabel = document.getElementById(\"viewerLoginLabel\");\n  var currentViewerProfile = null;\n  var currentViewerAuthenticated = false;\n  async function refreshViewerSession() {\n    if (!viewerLoginButton) return;\n    try {\n      var response = await fetch(\"/api/me\", {credentials:\"same-origin\",cache:\"no-store\"});\n      var result = await response.json().catch(function(){return {};});\n      if (!response.ok || !result.authenticated) { currentViewerProfile=null; currentViewerAuthenticated=false; viewerLoginButton.classList.remove(\"signed-in\"); viewerLoginButton.title=\"sign in with live chat code\"; if(viewerLoginLabel) viewerLoginLabel.textContent=\"sign in\"; return; }\n      currentViewerProfile=result.profile||null; currentViewerAuthenticated=true; viewerLoginButton.classList.add(\"signed-in\"); viewerLoginButton.title=\"signed in as \"+(result.viewer.username||\"viewer\"); if(viewerLoginLabel) viewerLoginLabel.textContent=result.viewer.username||\"account\";\n    } catch(e) { console.warn(\"viewer session check failed\",e); }\n  }\n  async function startChatCodeLogin() {\n    var r=await fetch(\"/api/login/code\",{method:\"POST\",credentials:\"same-origin\",cache:\"no-store\"}); var d=await r.json().catch(function(){return {};});\n    if(!r.ok||!d.ok) throw new Error(d.error===\"stream_offline\"?\"login is available only while the stream is live\":(d.error||\"could not create login code\"));\n    var loginOverlay = document.createElement(\"div\");\n    loginOverlay.style.cssText = \"position:fixed;inset:0;z-index:99999;background:rgba(5,8,18,.82);display:flex;align-items:center;justify-content:center;padding:20px;\";\n    var loginCard = document.createElement(\"div\");\n    loginCard.style.cssText = \"width:min(100%,360px);background:#151827;color:#fff;border:1px solid rgba(255,255,255,.14);border-radius:18px;padding:22px;text-align:center;box-shadow:0 18px 60px rgba(0,0,0,.4);font-family:inherit;\";\n    var loginTitle = document.createElement(\"div\");\n    loginTitle.textContent = \"Verify your login\";\n    loginTitle.style.cssText = \"font-size:18px;font-weight:700;margin-bottom:10px;\";\n    var loginHelp = document.createElement(\"p\");\n    loginHelp.textContent = \"Copy this command and paste it into the YouTube live chat:\";\n    loginHelp.style.cssText = \"font-size:13px;line-height:1.5;color:#c8ccda;margin:0 0 14px;\";\n    var loginCommand = document.createElement(\"div\");\n    loginCommand.textContent = \"!login \" + d.code;\n    loginCommand.style.cssText = \"font-size:24px;font-weight:800;letter-spacing:2px;background:rgba(255,255,255,.08);border-radius:10px;padding:13px;margin-bottom:12px;user-select:all;\";\n    var copyLogin = document.createElement(\"button\");\n    copyLogin.type = \"button\";\n    copyLogin.textContent = \"Copy command\";\n    copyLogin.style.cssText = \"width:100%;border:0;border-radius:10px;padding:12px;background:#8b7cff;color:#fff;font-weight:700;font-size:14px;cursor:pointer;\";\n    copyLogin.addEventListener(\"click\", async function() {\n      var command = \"!login \" + d.code;\n      try {\n        await navigator.clipboard.writeText(command);\n        copyLogin.textContent = \"Copied!\";\n      } catch (copyError) {\n        var helper = document.createElement(\"textarea\");\n        helper.value = command;\n        helper.setAttribute(\"readonly\", \"\");\n        helper.style.position = \"fixed\";\n        helper.style.opacity = \"0\";\n        document.body.appendChild(helper);\n        helper.select();\n        var copied = document.execCommand(\"copy\");\n        helper.remove();\n        copyLogin.textContent = copied ? \"Copied!\" : \"Select the command above to copy\";\n      }\n    });\n    var loginExpiry = document.createElement(\"p\");\n    loginExpiry.textContent = \"This code expires in 60 seconds.\";\n    loginExpiry.style.cssText = \"font-size:11px;color:#9298aa;margin:12px 0 0;\";\n    loginCard.append(loginTitle, loginHelp, loginCommand, copyLogin, loginExpiry);\n    loginOverlay.appendChild(loginCard);\n    document.body.appendChild(loginOverlay);\n    var closeLoginPrompt = function() { loginOverlay.remove(); };\n    try {\n      for(var n=0;n<30;n++){ await new Promise(function(ok){setTimeout(ok,2000);}); var sr=await fetch(\"/api/login/status\",{credentials:\"same-origin\",cache:\"no-store\"}); var st=await sr.json().catch(function(){return {};}); if(!sr.ok) throw new Error(\"code expired; try again\"); if(st.claimed){ if(!window.confirm(\"code claimed by @\"+st.username+\". is this your account?\")) throw new Error(\"account mismatch; try a new code\"); var cr=await fetch(\"/api/login/confirm\",{method:\"POST\",credentials:\"same-origin\",cache:\"no-store\"}); var cd=await cr.json().catch(function(){return {};}); if(!cr.ok||!cd.ok) throw new Error(cd.error||\"login failed\"); await refreshViewerSession(); if(currentViewerProfile) openProfile(currentViewerProfile); else window.alert(\"signed in as @\"+st.username); return; } }\n      throw new Error(\"no chat claim received; try again\");\n    } finally {\n      closeLoginPrompt();\n    }\n  }\n  if(viewerLoginButton) viewerLoginButton.addEventListener(\"click\",async function(){\n    if(!currentViewerAuthenticated){try{await startChatCodeLogin();}catch(e){try{await fetch(\"/api/login/fail\",{method:\"POST\",credentials:\"same-origin\",cache:\"no-store\"});}catch(reportError){console.warn(\"login failure announcement request failed\",reportError);}window.alert(e.message||\"sign in failed\");}return;}\n    if(!currentViewerProfile){window.alert(\"your account is connected; profile appears after your first live chat\");return;}\n    openProfile(currentViewerProfile);\n  });\n  var profileFooterRoot = document.getElementById(\"profileFooter\");\n  if(profileFooterRoot) profileFooterRoot.addEventListener(\"click\",async function(event){\n    var logoutButton=event.target.closest(\"#profileLogout\");\n    if(!logoutButton||!currentViewerAuthenticated)return;\n    logoutButton.disabled=true;\n    try {\n      var response=await fetch(\"/api/logout\",{method:\"POST\",credentials:\"same-origin\",cache:\"no-store\"});\n      if(!response.ok)throw new Error(\"logout failed; please try again\");\n      currentViewerProfile=null;currentViewerAuthenticated=false;\n      var modal=document.getElementById(\"profileModal\");if(modal)modal.classList.remove(\"open\");\n      await refreshViewerSession();\n    } catch(error) { window.alert(error.message||\"logout failed\"); logoutButton.disabled=false; }\n  });\n  refreshViewerSession();\n  // Start the data request before optional UI handlers are attached. A missing\n  // optional control must never prevent the public dashboard from loading.\n  load();\n  var searchInput = document.getElementById(\"viewerSearch\");\n  if (searchInput) searchInput.addEventListener(\"input\", function() {\n    searchTerm = String(searchInput.value || \"\").trim().toLowerCase();\n    var list=document.getElementById(\"userList\"); if(list) list.dataset.renderLimit=\"50\";\n    if(lastData) renderUsers(lastData.users || []);\n  });\n  document.querySelectorAll(\"#boardTabs button\").forEach(function(button) {\n    button.addEventListener(\"click\", function() {\n      activeBoardMode = button.getAttribute(\"data-mode\") || \"points\";\n      var list=document.getElementById(\"userList\"); if(list) list.dataset.renderLimit=\"50\";\n      document.querySelectorAll(\"#boardTabs button\").forEach(function(b){b.classList.toggle(\"active\", b === button);});\n      if (lastData) {\n        renderPodium(lastData.users || []);\n        renderUsers(lastData.users || []);\n      }\n    });\n  });\n  var profileClose = document.getElementById(\"profileClose\");\n  var profileModal = document.getElementById(\"profileModal\");\n  if (profileClose && profileModal) profileClose.addEventListener(\"click\", function(){profileModal.classList.remove(\"open\");});\n  if (profileModal) profileModal.addEventListener(\"click\", function(event){if(event.target.id === \"profileModal\") event.currentTarget.classList.remove(\"open\");});\n  var mobileBottomNav = document.querySelector(\".mobile-bottom-nav\");\n  if (mobileBottomNav) mobileBottomNav.addEventListener(\"click\", function(event) {\n    var button = event.target.closest(\"button[data-nav]\");\n    if (!button) return;\n    var target = button.getAttribute(\"data-nav\");\n    if (target === \"home\") window.scrollTo({top:0,behavior:\"smooth\"});\n    else if (target === \"ranks\") { var ranks = document.getElementById(\"leaderboard\"); if (ranks) ranks.scrollIntoView({behavior:\"smooth\",block:\"start\"}); }\n    else if (target === \"shop\") { var shopButton = document.getElementById(\"shopOpen\"); if (shopButton) shopButton.click(); }\n    else if (target === \"profile\") { var loginButton = document.getElementById(\"viewerLogin\"); if (loginButton) loginButton.click(); }\n  });\n  var adminToggle = document.getElementById(\"adminToggle\");\n  var adminPanel = document.getElementById(\"adminPanel\");\n  if (adminToggle && adminPanel) adminToggle.addEventListener(\"click\", function(){adminPanel.classList.toggle(\"open\");});\n  async function manualModerator(action) {\n    var status = document.getElementById(\"adminStatus\");\n    status.textContent = \"sending request...\";\n    var payload = {\n      key: document.getElementById(\"adminKey\").value,\n      action: action,\n      username: document.getElementById(\"modUsername\").value,\n      channelId: document.getElementById(\"modChannelId\").value,\n      givenBy: document.getElementById(\"modGivenBy\").value || \"admin\"\n    };\n    try {\n      var response = await fetch(\"/api/moderators/manual\", {\n        method: \"POST\", headers: {\"content-type\":\"application/json\"},\n        body: JSON.stringify(payload), cache: \"no-store\"\n      });\n      var result = await response.json();\n      if (!response.ok || !result.ok) throw new Error(result.error || result.message || \"moderator change failed\");\n      status.textContent = action === \"mod\" ? \"moderator added successfully\" : \"moderator removed successfully\";\n      await load();\n    } catch(error) {\n      status.textContent = error.message || \"request failed\";\n    }\n  }\n  // Moderator controls are intentionally hidden from the public dashboard.\n  // Bind these handlers only when the optional controls exist; otherwise a\n  // null-element error would stop the entire dashboard before load() runs.\n  var manualModButton = document.getElementById(\"manualMod\");\n  var manualUnmodButton = document.getElementById(\"manualUnmod\");\n  if (manualModButton) manualModButton.addEventListener(\"click\", function(){ manualModerator(\"mod\"); });\n  if (manualUnmodButton) manualUnmodButton.addEventListener(\"click\", function(){ manualModerator(\"unmod\"); });\n  setInterval(load, REFRESH_MS);\n  var resumeLoadTimer=0,lastResumeLoadAt=0;\n  function scheduleResumeLoad(){if(document.hidden||resumeLoadTimer)return;var wait=Math.max(0,2500-(Date.now()-lastResumeLoadAt));resumeLoadTimer=window.setTimeout(function(){resumeLoadTimer=0;if(document.hidden)return;lastResumeLoadAt=Date.now();load();},wait);}\n  window.addEventListener(\"pageshow\",scheduleResumeLoad);\n  window.addEventListener(\"focus\",scheduleResumeLoad);\n  document.addEventListener(\"visibilitychange\",scheduleResumeLoad);\n  setInterval(\n    function () {\n      if (lastData) {\n        document.getElementById(\n          \"duration\"\n        ).textContent =\n          formatDuration(\n            lastData.actualStartTime\n          );\n      }\n    },\n    60000\n  );\n})();";/* Emlee fast live-chat forwarder (Cron Trigger) */
export default {
  fetch: (request, env, ctx) => topChatWorker.fetch(request, env, ctx),
  async scheduled(event, env, ctx) {
    // Separate cron: counts saved chat even when nobody has the website open.
    if (event.cron === COLLECT_CRON) {
      try {
        await maybeCollectChat(env);
      } catch (error) {
        console.error("Scheduled chat collection failed", String(error?.message || error));
      }
      return;
    }
    try {
      await runBotForwarder(env);
    } catch (error) {
      console.error("Bot forwarder failed:", {
        message: String(error?.message || error),
        stack: error?.stack || null
      });
    }
  }
};



// Scheduled forwarder runs once per minute. Keep its loop below the cron interval
// and hold the D1 lock slightly longer to prevent overlapping executions.
const COLLECT_CRON = "*/2 * * * *"; // must match wrangler.jsonc
const FORWARD_LOCK_MS = 58_000;
const FORWARD_LOOP_MS = 55_000;
const FORWARD_MAX_SUBREQUESTS = 45;
const FORWARD_BUSY_POLL_MS = 3_000;
const FORWARD_QUIET_POLL_MS = 20_000;
const FORWARD_QUIET_AFTER_MS = 5 * 60 * 1000;

const forwardSleep = ms => new Promise(resolve => setTimeout(resolve, ms));

async function forwardMessagesToEmlieey(env, liveChatId, messages) {
  try {
    const response = await fetch(env.EMLEE_API_URL, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        token: env.EMLEE_API_TOKEN,
        action: "process_messages",
        liveChatId,
        messages
      }),
      signal: AbortSignal.timeout(25000)
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok || !result.ok) {
      console.error("Emlieey process_messages not confirmed", response.status, result);
      return false;
    }
    return true;
  } catch (error) {
    console.error("Emlieey process_messages failed", String(error?.message || error));
    return false;
  }
}

async function runBotForwarder(env) {
  if (!env.YOUTUBE_API_KEY || !env.EMLEE_API_URL || !env.EMLEE_API_TOKEN) return;

  const started = Date.now();
  let subrequests = 0;

  await env.DB.batch([
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS bot_forward_state (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      live_chat_id TEXT,
      page_token TEXT,
      lock_until INTEGER NOT NULL DEFAULT 0,
      paused_until INTEGER NOT NULL DEFAULT 0
    )`),
    env.DB.prepare(`INSERT OR IGNORE INTO bot_forward_state (id) VALUES (1)`),
    env.DB.prepare(INBOX_TABLE_SQL),
    env.DB.prepare("CREATE TABLE IF NOT EXISTS bot_outbox (id INTEGER PRIMARY KEY CHECK (id = 1), live_chat_id TEXT, items TEXT NOT NULL)"),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS bot_activity (
      id INTEGER PRIMARY KEY CHECK (id = 1), last_message_at INTEGER NOT NULL
    )`),
    // Points not collected within 24 hours are dropped so the table stays small.
    env.DB.prepare("DELETE FROM chat_inbox WHERE created_at < ?").bind(started - 86_400_000)
  ]);
  subrequests += 5;

  // Only one run at a time; a run that finds the lock taken simply exits.
  const lock = await env.DB.prepare(`
    UPDATE bot_forward_state SET lock_until = ?
    WHERE id = 1 AND lock_until < ? AND paused_until < ?
  `).bind(started + FORWARD_LOCK_MS, started, started).run();
  subrequests++;
  if (!Number(lock?.meta?.changes || 0)) return;

  const state = await env.DB.prepare(
    "SELECT live_chat_id, page_token FROM bot_forward_state WHERE id = 1"
  ).first();
  subrequests++;

  let liveChatId = state?.live_chat_id || null;
  let pageToken = state?.page_token || null;
  let pausedUntil = 0;
  let actualStartTime = null;
  const saveToInbox = async (chatId, items) => {
    await env.DB.prepare(
      "INSERT INTO chat_inbox (live_chat_id, actual_start_time, items, created_at) VALUES (?, ?, ?, ?)"
    ).bind(chatId, actualStartTime, JSON.stringify(items), Date.now()).run();
    subrequests++;
  };

  const activity = await env.DB.prepare("SELECT last_message_at FROM bot_activity WHERE id = 1").first();
  subrequests++;
  let lastMessageAt = Number(activity?.last_message_at || 0);
  const savedMessageAt = lastMessageAt;

  // Messages already counted but not yet confirmed by the bot.
  const outbox = await env.DB.prepare("SELECT live_chat_id, items FROM bot_outbox WHERE id = 1").first();
  subrequests++;
  let pending = outbox && outbox.live_chat_id === liveChatId ? JSON.parse(outbox.items) : [];
  const savedPending = outbox?.items || "[]";

  try {
    const videoResponse = await fetch(
      "https://www.googleapis.com/youtube/v3/videos?part=liveStreamingDetails" +
      "&fields=" + encodeURIComponent("items(liveStreamingDetails(activeLiveChatId,actualStartTime))") +
      "&id=" + encodeURIComponent(getVideoId(env)) +
      "&key=" + encodeURIComponent(env.YOUTUBE_API_KEY)
    );
    subrequests++;
    if (!videoResponse.ok) {
      const text = await videoResponse.text();
      if (videoResponse.status === 403 && /quota/i.test(text)) pausedUntil = Date.now() + 60 * 60 * 1000;
      console.error("Bot forwarder videos API error", videoResponse.status, text.slice(0, 1500));
      return;
    }
    const videoData = await videoResponse.json();
    const activeChatId = videoData?.items?.[0]?.liveStreamingDetails?.activeLiveChatId || null;
    actualStartTime = videoData?.items?.[0]?.liveStreamingDetails?.actualStartTime || null;
    if (!activeChatId) {
      if (liveChatId) await saveToInbox(null, []);
      liveChatId = null;
      pageToken = null;
      return;
    }
    if (activeChatId !== liveChatId) {
      liveChatId = activeChatId;
      pageToken = null; // new stream: start fresh
      pending = [];
      lastMessageAt = Date.now();
      await saveToInbox(liveChatId, []);
    }

    // After a restart or new stream, do not replay old chat; only the last minute.
    let coldStart = !pageToken;

    while (
      Date.now() - started < FORWARD_LOOP_MS &&
      subrequests < FORWARD_MAX_SUBREQUESTS
    ) {
      let url =
        "https://www.googleapis.com/youtube/v3/liveChat/messages" +
        "?liveChatId=" + encodeURIComponent(liveChatId) +
        "&part=snippet,authorDetails&maxResults=200" +
        "&fields=" + encodeURIComponent(
          "nextPageToken,pollingIntervalMillis,items(id,snippet(type,publishedAt,displayMessage,textMessageDetails)," +
          "authorDetails(channelId,displayName,profileImageUrl,isChatOwner,isChatModerator,isChatSponsor))"
        ) +
        "&key=" + encodeURIComponent(env.YOUTUBE_API_KEY);
      if (pageToken) url += "&pageToken=" + encodeURIComponent(pageToken);

      const chatResponse = await fetch(url);
      subrequests++;
      if (!chatResponse.ok) {
        const text = await chatResponse.text();
        if (chatResponse.status === 403 && /quota/i.test(text)) {
          pausedUntil = Date.now() + 60 * 60 * 1000;
        } else if (chatResponse.status === 400 || chatResponse.status === 404) {
          pageToken = null;
        }
        console.error("Bot forwarder chat API error", chatResponse.status, text.slice(0, 1500));
        break;
      }

      const data = await chatResponse.json();
      let toSend = Array.isArray(data.items) ? data.items : [];
      if (coldStart) {
        const cutoff = Date.now() - 60000;
        toSend = toSend.filter(item => Date.parse(item?.snippet?.publishedAt || "") >= cutoff);
      }

      // Count first: website totals must not depend on the bot answering.
      if (toSend.length) {
        await saveToInbox(liveChatId, toSend);
        lastMessageAt = Date.now();
        pending = pending.concat(toSend).slice(-200);
      }
      // Bot delivery retries separately; Apps Script skips ids it has already handled.
      if (pending.length) {
        const confirmed = await forwardMessagesToEmlieey(env, liveChatId, pending);
        subrequests += 2; // Apps Script answers through a redirect
        if (confirmed) pending = [];
      }
      coldStart = false;
      pageToken = data.nextPageToken || pageToken;

      const quiet = Date.now() - lastMessageAt > FORWARD_QUIET_AFTER_MS;
      const waitMs = Math.max(
        quiet ? FORWARD_QUIET_POLL_MS : FORWARD_BUSY_POLL_MS,
        Number(data.pollingIntervalMillis) || 0
      );
      if (Date.now() - started + waitMs >= FORWARD_LOOP_MS) break;
      await forwardSleep(waitMs);
    }
  } finally {
    const pendingJson = JSON.stringify(pending);
    if (pendingJson !== savedPending) {
      await env.DB.prepare("INSERT OR REPLACE INTO bot_outbox (id, live_chat_id, items) VALUES (1, ?, ?)")
        .bind(liveChatId, pendingJson).run().catch(error => console.error("Outbox save failed", error));
    }
    if (lastMessageAt !== savedMessageAt) {
      await env.DB.prepare(
        "INSERT OR REPLACE INTO bot_activity (id, last_message_at) VALUES (1, ?)"
      ).bind(lastMessageAt).run().catch(error => console.error("Activity save failed", error));
    }
    await env.DB.prepare(`
      UPDATE bot_forward_state
      SET live_chat_id = ?, page_token = ?, lock_until = 0, paused_until = ?
      WHERE id = 1
    `).bind(liveChatId, pageToken, pausedUntil).run().catch(error =>
      console.error("Bot forwarder state save failed", error)
    );
  }
}