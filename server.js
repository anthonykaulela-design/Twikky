const brokenMediaUrls = new Set();

function renderMessageBubbleContent(m) {
  const safeBody = escapeHtml(m.body || '');
  const resolvedUrl = m.media_url ? resolveUrl(m.media_url) : '';

  if (m.message_type === 'voice' && resolvedUrl) {
    if (brokenMediaUrls.has(resolvedUrl)) {
      return `<span class="text-xs opacity-70">Voice note unavailable (file missing after restart)</span>`;
    }
    return `
      <audio controls preload="metadata" data-media-src="${escapeHtml(resolvedUrl)}"
        class="max-w-[240px]"
        onerror="window.__onMediaError && window.__onMediaError(this)">
        <source src="${escapeHtml(resolvedUrl)}" type="${escapeHtml(m.mime_type || 'audio/webm')}">
      </audio>`;
  }

  if (m.message_type === 'video' && resolvedUrl) {
    if (brokenMediaUrls.has(resolvedUrl)) {
      return `<span class="text-xs opacity-70">Video note unavailable (file missing after restart)</span>`;
    }
    return `
      <video controls playsinline preload="metadata" data-media-src="${escapeHtml(resolvedUrl)}"
        class="max-w-[260px] rounded-lg"
        onerror="window.__onMediaError && window.__onMediaError(this)">
        <source src="${escapeHtml(resolvedUrl)}" type="${escapeHtml(m.mime_type || 'video/webm')}">
      </video>`;
  }

  return safeBody;
}

window.__onMediaError = (el) => {
  const src = el?.dataset?.mediaSrc || el?.currentSrc || '';
  if (src) brokenMediaUrls.add(src);
  const parent = el?.parentElement;
  if (parent && !parent.dataset.fallbackApplied) {
    parent.dataset.fallbackApplied = '1';
    parent.innerHTML = `<span class="text-xs opacity-70">Media unavailable on server</span>`;
  }
};

function syncMessagesDom(container, messages) {
  // Snapshot any currently playing media so polling never interrupts it
  const playing = new Map();
  container.querySelectorAll('audio, video').forEach((media) => {
    const key = media.dataset.mediaSrc || media.getAttribute('src');
    if (key && !media.paused && !media.ended) {
      playing.set(key, { currentTime: media.currentTime, volume: media.volume, muted: media.muted });
    }
  });

  const existingIds = Array.from(container.children).map((el) => el.dataset.msgId);
  const nextIds = messages.map((m, i) => String(m.id ?? `${m.created_at || ''}-${i}`));

  // Only rebuild if the message list actually changed
  if (
    existingIds.length === nextIds.length &&
    existingIds.every((id, i) => id === nextIds[i])
  ) {
    return;
  }

  const frag = document.createDocumentFragment();
  messages.forEach((m, i) => {
    const id = nextIds[i];
    const existing = container.querySelector(`[data-msg-id="${CSS.escape(id)}"]`);
    if (existing) {
      // Reuse existing node (and its <audio>/<video> state) if already mounted
      frag.appendChild(existing);
      return;
    }

    const row = document.createElement('div');
    row.dataset.msgId = id;
    row.className = 'msg-row'; // keep your existing bubble classes
    row.innerHTML = renderMessageBubbleContent(m);
    frag.appendChild(row);
  });

  container.replaceChildren(frag);

  // Restore playback position if a node was moved
  container.querySelectorAll('audio, video').forEach((media) => {
    const key = media.dataset.mediaSrc || media.getAttribute('src');
    const state = key && playing.get(key);
    if (state) {
      media.currentTime = state.currentTime;
      media.volume = state.volume;
      media.muted = state.muted;
      media.play().catch(() => {});
    }
  });
}