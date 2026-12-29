const SEASONAL_OPT_OUT_KEY = 'drowsyVocalsSeasonalEffectsOptOut';
const LEGACY_HALLOWEEN_OPT_OUT_KEY = 'drowsyVocalsHalloweenOptOut';
const THEME_KEY = 'drowsyVocalsTheme';

// Site-styled replacement for the browser's confirm, alert and prompt boxes
const openSitePopup = ({ title, subtitle = '', message = '', inputLabel = '', confirmLabel = 'Confirm', cancelLabel = 'Cancel', danger = false }) => new Promise((resolve) => {
  const popup = document.createElement('dialog');
  popup.className = 'action-popup';
  popup.innerHTML = `
    <header class="action-popup-header">
      <div><h2></h2><p></p></div>
      <button type="button" class="action-popup-close" data-popup-cancel aria-label="Close">&times;</button>
    </header>
    <form class="action-popup-body" method="dialog">
      <p></p>
      <label for="sitePopupInput"></label>
      <input id="sitePopupInput" type="text" autocomplete="off">
      <div class="action-popup-footer">
        <button type="button" data-popup-cancel></button>
        <button type="submit" value="ok"></button>
      </div>
    </form>`;

  const [subtitleEl, messageEl] = popup.querySelectorAll('p');
  const label = popup.querySelector('label');
  const input = popup.querySelector('input');
  const cancelButton = popup.querySelector('.action-popup-footer [data-popup-cancel]');
  const confirmButton = popup.querySelector('[value="ok"]');

  popup.querySelector('h2').textContent = title;
  subtitleEl.textContent = subtitle;
  messageEl.textContent = message;
  label.textContent = inputLabel;
  cancelButton.textContent = cancelLabel;
  confirmButton.textContent = confirmLabel;
  confirmButton.classList.toggle('is-danger', danger);
  if (!subtitle) subtitleEl.remove();
  if (!message) messageEl.remove();
  if (!inputLabel) {
    label.remove();
    input.remove();
  }

  popup.querySelectorAll('[data-popup-cancel]').forEach((button) => button.addEventListener('click', () => popup.close('')));
  popup.addEventListener('close', () => {
    const accepted = popup.returnValue === 'ok';
    popup.remove();
    if (inputLabel) resolve(accepted ? input.value.trim() : null);
    else resolve(accepted);
  });
  if (!cancelLabel) cancelButton.remove();

  document.body.appendChild(popup);
  popup.showModal();
  (inputLabel ? input : cancelLabel ? cancelButton : confirmButton).focus();
});

const confirmedForms = new WeakSet();

// Forms and submit buttons marked with data-confirm ask before submitting
document.addEventListener('submit', async (event) => {
  const form = event.target;
  const { submitter } = event;
  const source = submitter?.dataset.confirm ? submitter : form;
  const { confirm: message, confirmTitle, confirmSubtitle, confirmLabel, confirmDanger } = source.dataset;
  if (!message || confirmedForms.has(form)) return;

  event.preventDefault();
  event.stopImmediatePropagation();
  const accepted = await openSitePopup({
    title: confirmTitle || 'Please confirm',
    subtitle: confirmSubtitle,
    message,
    confirmLabel,
    danger: confirmDanger !== undefined
  });
  if (!accepted) return;

  confirmedForms.add(form);
  form.requestSubmit(submitter || undefined);
  confirmedForms.delete(form);
}, true);

const readDarkMode = () => {
  try {
    return window.localStorage.getItem(THEME_KEY) === 'dark';
  } catch (error) {
    console.warn('Theme preference could not be read:', error);
    return false;
  }
};

const saveDarkMode = (enabled) => {
  try {
    window.localStorage.setItem(THEME_KEY, enabled ? 'dark' : 'light');
  } catch (error) {
    console.warn('Theme preference could not be saved:', error);
  }
};

const THEME_CELL_SELECTOR = [
  '.roster-content > table tbody td.shift-cell',
  '.roster-content > table tbody td.house-cell',
  '.roster-content > table tbody td.activity-cell',
  '.roster-content > table tbody td.status-cell'
].join(', ');

const darkenThemeCellColor = (color) => {
  const match = color.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)(?:,\s*([\d.]+))?\)/);
  if (!match || match[4] === '0') return null;

  const channels = [Number(match[1]), Number(match[2]), Number(match[3])];
  const luminanceWeights = [0.2126, 0.7152, 0.0722];
  const luminance = channels.reduce((total, channel, index) => {
    const normalized = channel / 255;
    const linearChannel = normalized <= 0.03928
      ? normalized / 12.92
      : ((normalized + 0.055) / 1.055) ** 2.4;
    return total + luminanceWeights[index] * linearChannel;
  }, 0);
  const factor = Math.min(1, 0.22 / Math.max(luminance, 0.01));

  return `rgb(${channels.map((channel) => Math.round(channel * factor)).join(', ')})`;
};

const updateThemeCellColors = (enabled) => {
  document.querySelectorAll(THEME_CELL_SELECTOR).forEach((cell) => {
    cell.style.removeProperty('--dark-mode-cell-bg');
    if (!enabled) return;

    const darkColor = darkenThemeCellColor(window.getComputedStyle(cell).backgroundColor);
    if (darkColor) cell.style.setProperty('--dark-mode-cell-bg', darkColor);
  });
};

const renderThemeToggle = (enabled) => {
  document.documentElement.dataset.theme = enabled ? 'dark' : 'light';
  updateThemeCellColors(enabled);
  document.querySelectorAll('[data-theme-toggle]').forEach((toggle) => {
    toggle.setAttribute('aria-pressed', String(enabled));
    const icon = toggle.querySelector('.material-symbols-outlined');
    const label = toggle.querySelector('[data-theme-label]');
    if (icon) icon.textContent = enabled ? 'light_mode' : 'dark_mode';
    if (label) label.textContent = enabled ? 'Light mode' : 'Dark mode';
  });
};

const initializeTheme = () => {
  const enabled = readDarkMode();
  renderThemeToggle(enabled);
  document.querySelectorAll('[data-theme-toggle]').forEach((toggle) => {
    toggle.addEventListener('click', () => {
      const nextEnabled = document.documentElement.dataset.theme !== 'dark';
      saveDarkMode(nextEnabled);
      renderThemeToggle(nextEnabled);
    });
  });
};

initializeTheme();

const readSeasonalOptOut = () => {
  try {
    return window.localStorage.getItem(SEASONAL_OPT_OUT_KEY) === 'true'
      || window.localStorage.getItem(LEGACY_HALLOWEEN_OPT_OUT_KEY) === 'true';
  } catch (error) {
    console.warn('Seasonal theme preference could not be read:', error);
    return false;
  }
};

const saveSeasonalOptOut = (disabled) => {
  try {
    window.localStorage.setItem(SEASONAL_OPT_OUT_KEY, String(disabled));
  } catch (error) {
    console.warn('Seasonal theme preference could not be saved:', error);
  }
};

const initializeSeasonalTheme = () => {
  const seasonalTheme = window.drowsySeasonalTheme;
  if (!['halloween', 'christmas'].includes(seasonalTheme) || !document.body) return;

  const seasonalEffects = document.createElement('div');
  seasonalEffects.className = `seasonal-effects seasonal-effects-${seasonalTheme}`;
  seasonalEffects.setAttribute('aria-hidden', 'true');
  const decorations = seasonalTheme === 'christmas'
    ? [
      { symbol: '❄️', kind: 'snow' }, { symbol: '❄️', kind: 'snow' },
      { symbol: '❄️', kind: 'snow' }, { symbol: '❄️', kind: 'snow' },
      { symbol: '❄️', kind: 'snow' }, { symbol: '❄️', kind: 'snow' },
      { symbol: '❄️', kind: 'snow' }, { symbol: '❄️', kind: 'snow' },
      { symbol: '🎄', kind: 'accent' }, { symbol: '🎁', kind: 'accent' },
      { symbol: '✨', kind: 'accent' }
    ]
    : [
      { symbol: '🦇', kind: 'bat' }, { symbol: '👻', kind: 'ghost' },
      { symbol: '🍂', kind: 'leaf' }, { symbol: '🦇', kind: 'bat' },
      { symbol: '🎃', kind: 'pumpkin' }, { symbol: '🍂', kind: 'leaf' }
    ];
  decorations.forEach(({ symbol, kind }, index) => {
    const decoration = document.createElement('span');
    decoration.className = `seasonal-decoration seasonal-decoration-${kind}`;
    decoration.textContent = symbol;
    decoration.style.setProperty('--seasonal-index', String(index));
    decoration.style.setProperty('--seasonal-left', `${(index * 37) % 94 + 3}%`);
    decoration.style.setProperty('--seasonal-duration', `${10 + (index % 5) * 2.2}s`);
    decoration.style.setProperty('--seasonal-delay', `${-index * 1.7}s`);
    decoration.style.setProperty('--seasonal-size', `${1.1 + (index % 4) * 0.3}rem`);
    seasonalEffects.appendChild(decoration);
  });

  const toggle = document.createElement('button');
  toggle.type = 'button';
  toggle.className = 'seasonal-effects-toggle';
  toggle.setAttribute('aria-pressed', 'false');
  toggle.addEventListener('click', () => {
    const disabled = !document.body.classList.contains('halloween-effects-disabled');
    saveSeasonalOptOut(disabled);
    renderSeasonalTheme();
  });

  const renderSeasonalTheme = () => {
    const disabled = readSeasonalOptOut();
    document.body.classList.toggle('halloween-effects-disabled', disabled);
    document.body.classList.toggle('halloween-seasonal-active', !disabled);
    document.body.classList.toggle('christmas-seasonal-active', !disabled);
    document.body.classList.add(`seasonal-theme-${seasonalTheme}`);
    toggle.textContent = disabled ? 'Enable seasonal effects' : 'Disable seasonal effects';
    toggle.setAttribute('aria-pressed', String(!disabled));
    if (!disabled && !seasonalEffects.isConnected) document.body.appendChild(seasonalEffects);
    if (disabled && seasonalEffects.isConnected) seasonalEffects.remove();
  };

  document.body.appendChild(toggle);
  renderSeasonalTheme();
};

initializeSeasonalTheme();

const navMenuToggle = document.querySelector('.nav-menu-toggle');
const primaryNavigation = document.getElementById('primaryNavigation');
if (navMenuToggle && primaryNavigation) {
  navMenuToggle.addEventListener('click', () => {
    const isOpen = primaryNavigation.classList.toggle('is-open');
    navMenuToggle.setAttribute('aria-expanded', String(isOpen));
  });
}

const rosterFilters = ['rosterSearch', 'rosterRankFilter', 'rosterHouseFilter', 'rosterActivityFilter', 'rosterAlertFilter'].map((id) => document.getElementById(id));
if (rosterFilters[0] && rosterFilters[1] && rosterFilters[3]) {
  const applyRosterFilters = () => {
    const search = (document.getElementById('rosterSearch')?.value || '').toLowerCase().trim();
    const rank = (document.getElementById('rosterRankFilter')?.value || '').toLowerCase().trim();
    const house = (document.getElementById('rosterHouseFilter')?.value || '').toLowerCase().trim();
    const activity = (document.getElementById('rosterActivityFilter')?.value || '').toLowerCase().trim();
    const alertFilter = (document.getElementById('rosterAlertFilter')?.value || '').toLowerCase().trim();

    document.querySelectorAll('.roster-user-row').forEach((row) => {
      const matchesSearch = !search || row.dataset.search.includes(search);
      const matchesRank = !rank || (row.dataset.rank || '').toLowerCase() === rank;
      const matchesHouse = !house || (row.dataset.house || '').toLowerCase() === house;
      const matchesActivity = !activity || (row.dataset.activity || '').toLowerCase() === activity;

      let matchesAlert = true;
      if (alertFilter === 'promo') {
        matchesAlert = Boolean(row.dataset.promotionReady);
      } else if (alertFilter === 'inactive') {
        matchesAlert = Boolean(row.dataset.inactiveRisk);
      }

      row.hidden = !(matchesSearch && matchesRank && matchesHouse && matchesActivity && matchesAlert);
    });

    document.querySelectorAll('.vacant-row').forEach((row) => {
      const matchesRank = !rank || (row.dataset.rank || '').toLowerCase() === rank;
      row.hidden = !matchesRank;
    });

    // Also hide rank headers if all rows under that rank are hidden
    document.querySelectorAll('.rank-group-header').forEach((header) => {
      const rankGroup = (header.dataset.rankGroup || '').toLowerCase();
      if (!rankGroup) return;
      const hasVisible = Array.from(document.querySelectorAll(`.roster-user-row[data-rank="${rankGroup}"], .vacant-row[data-rank="${rankGroup}"]`)).some((r) => !r.hidden);
      header.hidden = !hasVisible;
    });
  };
  rosterFilters.filter(Boolean).forEach((field) => {
    field.addEventListener('input', applyRosterFilters);
    field.addEventListener('change', applyRosterFilters);
  });
}

const awardTarget = document.getElementById('awardTarget');
const awardSelectedMembers = document.getElementById('awardSelectedMembers');
const awardSelectedInputs = document.getElementById('awardSelectedInputs');
if (awardTarget && awardSelectedMembers && awardSelectedInputs) {
  const selectedMembers = new Map();

  const renderSelectedMembers = () => {
    awardSelectedMembers.replaceChildren();
    awardSelectedInputs.replaceChildren();

    selectedMembers.forEach((displayName, discordId) => {
      const pill = document.createElement('span');
      pill.className = 'award-member-pill';

      const name = document.createElement('span');
      name.textContent = displayName;
      pill.appendChild(name);

      const removeButton = document.createElement('button');
      removeButton.type = 'button';
      removeButton.className = 'award-member-pill-remove';
      removeButton.setAttribute('aria-label', `Remove ${displayName}`);
      removeButton.textContent = '×';
      removeButton.addEventListener('click', () => {
        selectedMembers.delete(discordId);
        renderSelectedMembers();
      });
      pill.appendChild(removeButton);
      awardSelectedMembers.appendChild(pill);

      const input = document.createElement('input');
      input.type = 'hidden';
      input.name = 'discordId';
      input.value = discordId;
      awardSelectedInputs.appendChild(input);
    });
  };

  awardTarget.addEventListener('change', () => {
    const selectedOption = awardTarget.options[awardTarget.selectedIndex];
    if (!selectedOption?.value || selectedMembers.has(selectedOption.value)) {
      awardTarget.value = '';
      return;
    }

    selectedMembers.set(selectedOption.value, selectedOption.dataset.displayName || selectedOption.textContent.trim());
    renderSelectedMembers();
    awardTarget.value = '';
  });
}

const navDropdownTriggers = Array.from(document.querySelectorAll('.nav-notifications-trigger, .nav-account-trigger, .nav-guidelines-trigger'));
const closeNavDropdowns = (exceptTrigger = null) => {
  navDropdownTriggers.forEach((trigger) => {
    if (trigger === exceptTrigger) return;
    trigger.setAttribute('aria-expanded', 'false');
    const menu = document.getElementById(trigger.getAttribute('aria-controls'));
    if (menu) menu.classList.remove('is-open');
  });
};

navDropdownTriggers.forEach((trigger) => {
  trigger.addEventListener('click', () => {
    const menu = document.getElementById(trigger.getAttribute('aria-controls'));
    if (!menu) return;
    const isOpen = menu.classList.toggle('is-open');
    if (isOpen) closeNavDropdowns(trigger);
    trigger.setAttribute('aria-expanded', String(isOpen));
  });
});

document.addEventListener('click', (event) => {
  if (!event.target.closest('nav')) closeNavDropdowns();
});

document.addEventListener('keydown', (event) => {
  if (event.key !== 'Escape') return;
  closeNavDropdowns();
  if (navMenuToggle && primaryNavigation) {
    primaryNavigation.classList.remove('is-open');
    navMenuToggle.setAttribute('aria-expanded', 'false');
  }
});

// REFRESH SHARED DATA VIEWS WHEN ANOTHER USER SAVES A CHANGE.
let lastLocalSaveTime = 0;
let lastUserInputTime = 0;
let pendingLiveReload = false;

// Track user input/typing globally so live reload never interrupts active typing or interaction
document.addEventListener("input", () => {
  lastUserInputTime = Date.now();
}, true);

document.addEventListener("keydown", () => {
  lastUserInputTime = Date.now();
}, true);

document.addEventListener("submit", () => {
  lastLocalSaveTime = Date.now();
  lastUserInputTime = Date.now();
}, true);

const isUserInteracting = () => {
  const active = document.activeElement;
  const tag = active?.tagName;
  const isInput = tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || Boolean(active?.isContentEditable);
  const hasOpenDialog = Boolean(document.querySelector("dialog[open]"));
  const isDragging = Boolean(document.querySelector(".is-dragging"));
  const typedRecently = (Date.now() - lastUserInputTime) < 5000;
  const savedRecently = (Date.now() - lastLocalSaveTime) < 5000;
  return isInput || hasOpenDialog || isDragging || typedRecently || savedRecently;
};

let rosterUpdateInProgress = false;

const refreshRosterWithoutReload = async () => {
  if (rosterUpdateInProgress) return;
  rosterUpdateInProgress = true;

  try {
    const response = await fetch(window.location.href, { cache: "no-store", headers: { "X-Requested-With": "XMLHttpRequest" } });
    if (!response.ok) throw new Error("Roster update failed");

    const html = await response.text();
    const parsedDocument = new DOMParser().parseFromString(html, "text/html");
    const currentContent = document.querySelector(".roster-content");
    const updatedContent = parsedDocument.querySelector(".roster-content");
    if (!currentContent || !updatedContent) return;

    const currentRows = new Map();
    currentContent.querySelectorAll(".roster-user-row").forEach((row) => {
      const discordId = row.querySelector("[data-discord-id]")?.dataset.discordId;
      if (discordId) currentRows.set(discordId, row);
    });

    updatedContent.querySelectorAll(".roster-user-row").forEach((updatedRow) => {
      const discordId = updatedRow.querySelector("[data-discord-id]")?.dataset.discordId;
      const currentRow = discordId ? currentRows.get(discordId) : null;
      if (!currentRow) return;

      const currentCells = currentRow.querySelectorAll(":scope > td");
      const updatedCells = updatedRow.querySelectorAll(":scope > td");
      updatedCells.forEach((updatedCell, index) => {
        const currentCell = currentCells[index];
        if (!currentCell || currentCell.querySelector("input[name='attendees']")) return;
        if (currentCell.querySelector(".roster-action-menu")) return;
        currentCell.innerHTML = updatedCell.innerHTML;
        for (const attribute of updatedCell.attributes) {
          currentCell.setAttribute(attribute.name, attribute.value);
        }
      });

      for (const attribute of updatedRow.attributes) {
        currentRow.setAttribute(attribute.name, attribute.value);
      }
    });

    const currentStats = document.querySelector(".roster-counts");
    const updatedStats = parsedDocument.querySelector(".roster-counts");
    if (currentStats && updatedStats) currentStats.innerHTML = updatedStats.innerHTML;
  } catch (error) {
    console.warn("Live roster update failed:", error.message);
  } finally {
    rosterUpdateInProgress = false;
  }
};

const triggerOrScheduleReload = () => {
  if (isUserInteracting()) {
    pendingLiveReload = true;
    return;
  }
  if (window.location.pathname === "/roster") {
    refreshRosterWithoutReload();
    return;
  }
  window.location.reload();
};

if (window.io && ["/roster", "/events", "/bingo", "/roster-planner", "/settings", "/reports", "/loa", "/feedback", "/dashboard", "/staff-guidelines", "/higher-guidelines"].includes(window.location.pathname)) {
  const liveSocket = window.io();
  liveSocket.on("data-updated", () => triggerOrScheduleReload());

  // Periodically check if there's a pending reload once the user is completely idle
  setInterval(() => {
    if (pendingLiveReload && !isUserInteracting()) {
      pendingLiveReload = false;
      if (window.location.pathname === "/roster") {
        refreshRosterWithoutReload();
      } else {
        window.location.reload();
      }
    }
  }, 2000);
}

// SHARED AVATAR RENDERING HELPERS (USED BY THE ONLINE-NOW BAR AND VIEW-USER POPUP)
const escapeHtml = (str) => (str || "").toString().replace(/[&<>"']/g, (c) => ({
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;"
}[c]));

const renderAvatarHtml = (user, size, online) => {
  const initial = escapeHtml((user.displayName || user.discordUser || user.discordId || "?").trim().charAt(0).toUpperCase() || "?");
  const fontSize = Math.floor(size / 2.2);
  const initialsHtml = `<span class="avatar-initials" style="${user.avatarUrl ? 'display:none;' : ''}width:${size}px;height:${size}px;font-size:${fontSize}px;">${initial}</span>`;
  const imgHtml = user.avatarUrl
    ? `<img class="avatar-img" src="${escapeHtml(user.avatarUrl)}" alt="${escapeHtml(user.displayName)}" style="width:${size}px;height:${size}px;" onerror="this.style.display='none';if(this.nextElementSibling)this.nextElementSibling.style.display='flex';">`
    : '';

  const idleClass = online && user.presenceStatus === "idle" ? " is-idle" : "";
  return `<span class="avatar-wrapper${online ? " is-online" : ""}${idleClass}" data-discord-id="${escapeHtml(user.discordId)}" style="width:${size}px;height:${size}px;" title="${escapeHtml(user.displayName)}">${imgHtml}${initialsHtml}<span class="avatar-online-dot"></span></span>`;
};

// GLOBAL PRESENCE HEARTBEAT (KEEPS ACTIVE USERS ONLINE ACROSS ALL PAGES)
const IDLE_AFTER_MS = 5 * 60 * 1000;
const presenceEnabled = Boolean(document.querySelector(".nav-account-menu"));
let presenceStatus = "active";
let lastPresenceActivity = Date.now();

const updatePresenceAvatars = (discordId, status) => {
  if (!discordId) return;
  document.querySelectorAll(`.avatar-wrapper[data-discord-id="${CSS.escape(discordId)}"]`).forEach((avatar) => {
    avatar.classList.add("is-online");
    avatar.classList.toggle("is-idle", status === "idle");
  });
};

const sendPresencePing = (status = presenceStatus) => {
  fetch("/api/presence", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ status }),
    cache: "no-store"
  }).then((response) => (response.ok ? response.json() : Promise.reject(new Error("Presence update failed"))))
    .then((payload) => updatePresenceAvatars(payload.discordId, payload.presenceStatus))
    .catch(() => {});
};

const markPresenceActive = () => {
  lastPresenceActivity = Date.now();
  if (presenceStatus !== "active") {
    presenceStatus = "active";
    sendPresencePing();
  }
};

if (presenceEnabled) {
  ["click", "keydown", "input", "mousemove", "scroll", "touchstart"].forEach((eventName) => {
    document.addEventListener(eventName, markPresenceActive, { passive: true });
  });

  setInterval(() => {
    if (presenceStatus === "active" && Date.now() - lastPresenceActivity >= IDLE_AFTER_MS) {
      presenceStatus = "idle";
      sendPresencePing();
    }
  }, 10000);

  // Periodic heartbeat every 45s (well within 2 minute cutoff)
  sendPresencePing();
  setInterval(() => sendPresencePing(), 45000);

  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") {
      sendPresencePing();
    }
  });
}

// LIVE "WHO'S ONLINE" PRESENCE, POLLED WHILE THE ROSTER IS OPEN
const onlineNowBar = document.getElementById("onlineNowBar");

if (onlineNowBar) {
  const onlineNowAvatars = onlineNowBar.querySelector(".online-now-avatars");

  const refreshOnlineUsers = () => {
    if (!onlineNowAvatars) return;

    fetch("/api/online-users", { cache: "no-store" })
      .then((response) => (response.ok ? response.json() : Promise.reject(new Error("Request failed"))))
      .then((payload) => {
        const onlineUsers = payload.onlineUsers || [];

        onlineNowAvatars.innerHTML = "";

        if (onlineUsers.length === 0) {
          const empty = document.createElement("span");
          empty.className = "online-now-empty";
          empty.textContent = "No one else online right now.";
          onlineNowAvatars.appendChild(empty);
        } else {
          onlineUsers.forEach((user) => {
            onlineNowAvatars.insertAdjacentHTML("beforeend", renderAvatarHtml(user, 32, true));
          });
        }

        document.querySelectorAll(".roster-content table .avatar-wrapper").forEach((el) => {
          const isOnline = onlineUsers.some((user) => user.discordId === el.dataset.discordId);
          el.classList.toggle("is-online", isOnline);
          const onlineUser = onlineUsers.find((user) => user.discordId === el.dataset.discordId);
          el.classList.toggle("is-idle", isOnline && onlineUser?.presenceStatus === "idle");
        });
      })
      .catch(() => {});
  };

  // Run immediately on page load and poll every 15s
  refreshOnlineUsers();
  setInterval(refreshOnlineUsers, 15000);
}

let discordMembersById = new Map();
const refreshDiscordPresence = () => {
  fetch("/api/discord-presence", { cache: "no-store" })
    .then((response) => (response.ok ? response.json() : Promise.reject(new Error("Discord presence unavailable"))))
    .then((payload) => {
      discordMembersById = new Map((payload.members || []).map((member) => [member.userId, member]));
      document.querySelectorAll(".avatar-wrapper[data-discord-id]").forEach((avatar) => {
        avatar.classList.toggle("is-discord-online", discordMembersById.has(avatar.dataset.discordId));
      });
    })
    .catch(() => {});
};
if (presenceEnabled) {
  refreshDiscordPresence();
  setInterval(refreshDiscordPresence, 30000);
}


// The roster action menu is fixed to the screen so the table cannot clip it.
const closeActionMenus = (except) => {
  document.querySelectorAll(".roster-action-menu[open]").forEach((menu) => {
    if (menu !== except) menu.open = false;
  });
};
document.addEventListener("toggle", (event) => {
  const menu = event.target;
  if (!menu.matches?.(".roster-action-menu") || !menu.open) return;
  closeActionMenus(menu);
  const items = menu.querySelector(".roster-action-menu-items");
  const trigger = menu.querySelector("summary").getBoundingClientRect();
  // A transformed ancestor (the page-enter animation) shifts fixed elements, so measure that offset.
  items.style.top = items.style.left = "0px";
  const origin = items.getBoundingClientRect();
  const below = trigger.bottom + 4;
  const fitsBelow = below + origin.height <= window.innerHeight;
  items.style.top = `${(fitsBelow ? below : Math.max(4, trigger.top - 4 - origin.height)) - origin.top}px`;
  items.style.left = `${Math.max(4, trigger.right - origin.width) - origin.left}px`;
}, true);
document.addEventListener("click", (event) => {
  const menu = event.target.closest(".roster-action-menu");
  closeActionMenus(event.target.closest(".roster-action-menu-items button") ? null : menu);
});
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape") closeActionMenus();
});
window.addEventListener("scroll", () => closeActionMenus(), true);
window.addEventListener("resize", () => closeActionMenus());

const addUserPopup = document.getElementById("addUserPopup");
const openAddUserPopup = document.getElementById("openAddUserPopup");
const closeAddUserPopup = document.getElementById("closeAddUserPopup");
const editUserPopup = document.getElementById("editUserPopup");
const closeEditUserPopup = document.getElementById("closeEditUserPopup");
const promoteUserPopup = document.getElementById("promoteUserPopup");
const closePromoteUserPopup = document.getElementById("closePromoteUserPopup");
const viewUserPopup = document.getElementById("viewUserPopup");
const closeViewUserPopup = document.getElementById("closeViewUserPopup");

if (addUserPopup && openAddUserPopup && closeAddUserPopup) {
  // Add user button opens a modal dialog.
  openAddUserPopup.addEventListener("click", () => {
    addUserPopup.returnValue = "";
    addUserPopup.showModal();
  });

  // Close button closes the dialog box.
  closeAddUserPopup.addEventListener("click", () => {
    addUserPopup.close();
  });

  // Form close logs an event for debugging modal flow.
  addUserPopup.addEventListener("close", () => {
    console.log(`Dialog closed. Return value: "${addUserPopup.returnValue}"`);
  });
}

if (editUserPopup && closeEditUserPopup) {
  const editButtons = document.querySelectorAll(".editBtn");
  const editOriginalDiscordId = document.getElementById("editOriginalDiscordId");
  const editDiscordId = document.getElementById("editDiscordId");
  const editDisplayName = document.getElementById("editDisplayName");
  const editDiscordUser = document.getElementById("editDiscordUser");
  const editAccountType = document.getElementById("editAccountType");
  const editHireDate = document.getElementById("editHireDate");
  const editLastPromotion = document.getElementById("editLastPromotion");
  const editHouse = document.getElementById("editHouse");
  const editHousePoints = document.getElementById("editHousePoints");
  const editActivity = document.getElementById("editActivity");
  const editWeeksActivity = document.getElementById("editWeeksActivity");
  const editShift = document.getElementById("editShift");
  const editPassword = document.getElementById("editPassword");
  const editOnboardingComplete = document.getElementById("editOnboardingComplete");
  const editHostTrainingComplete = document.getElementById("editHostTrainingComplete");

  editButtons.forEach((button) => {
    button.addEventListener("click", () => {
      const {
        discordId,
        displayName,
        discordUser,
        accountType,
        hireDate,
        lastPromotion,
        house,
        housePoints,
        activity,
        weeksActivity,
        shift,
        onboardingComplete,
        hostTrainingComplete
      } = button.dataset;

      editOriginalDiscordId.value = discordId || "";
      document.getElementById("editUserName").textContent = displayName || discordUser || discordId || "";
      document.getElementById("editForcePasswordReset").checked = false;
      editDiscordId.value = discordId || "";
      editDisplayName.value = displayName || "";
      editDiscordUser.value = discordUser || "";
      editAccountType.value = accountType || "Tired Esquire";
      editHireDate.value = hireDate || "";
      editLastPromotion.value = lastPromotion || hireDate || "";
      if (editHouse) editHouse.value = house || "Stubo United";
      if (editHousePoints) editHousePoints.value = housePoints || 0;
      editActivity.value = activity || "Active";
      editWeeksActivity.value = weeksActivity || 0;
      editShift.value = shift || "NA";
      editPassword.value = "";
      editOnboardingComplete.checked = Boolean(onboardingComplete);
      editHostTrainingComplete.checked = Boolean(hostTrainingComplete);

      editUserPopup.returnValue = "";
      editUserPopup.showModal();
    });
  });

  closeEditUserPopup.addEventListener("click", () => {
    editUserPopup.close();
  });
}
if (viewUserPopup && closeViewUserPopup) {
  const viewButtons = document.querySelectorAll(".viewBtn");
  const viewAvatar = document.getElementById("viewAvatar");
  const viewUserHeader = viewUserPopup.querySelector(".view-user-header");
  const viewDiscordPresence = document.getElementById("viewDiscordPresence");
  const viewDisplayName = document.getElementById("viewDisplayName");
  const viewDiscordUser = document.getElementById("viewDiscordUser");
  const viewDiscordId = document.getElementById("viewDiscordId");
  const viewAccountType = document.getElementById("viewAccountType");
  const viewHouse = document.getElementById("viewHouse");
  const viewHousePoints = document.getElementById("viewHousePoints");
  const viewShift = document.getElementById("viewShift");
  const viewActivity = document.getElementById("viewActivity");
  const viewWeeksActivity = document.getElementById("viewWeeksActivity");
  const viewHireDate = document.getElementById("viewHireDate");
  const viewOnboarding = document.getElementById("viewOnboarding");
  const viewHostTraining = document.getElementById("viewHostTraining");
  const viewPromotionStatus = document.getElementById("viewPromotionStatus");
  const viewInactivityStatus = document.getElementById("viewInactivityStatus");
  const viewUserTimeline = document.getElementById("viewUserTimeline");
  const viewTimeInGrade = document.getElementById("viewTimeInGrade");
  const viewTabs = viewUserPopup.querySelectorAll("[data-view-tab]");
  const showViewTab = (name) => {
    viewTabs.forEach((tab) => {
      const active = tab.dataset.viewTab === name;
      tab.classList.toggle("is-active", active);
      tab.setAttribute("aria-pressed", String(active));
    });
    viewUserPopup.querySelectorAll("[data-view-panel]").forEach((panel) => {
      panel.hidden = panel.dataset.viewPanel !== name;
    });
  };
  viewTabs.forEach((tab) => tab.addEventListener("click", () => showViewTab(tab.dataset.viewTab)));

  viewButtons.forEach((button) => {
    button.addEventListener("click", () => {
      const {
        discordId,
        displayName,
        discordUser,
        accountType,
        house,
        housePoints,
        shift,
        activity,
        weeksActivity,
        hireDate,
        avatarUrl,
        profileBackgroundUrl,
        onboardingComplete,
        hostTrainingComplete,
        lastPromotion,
        timeInGrade,
        minDaysRequired,
        promotionReady,
        inactiveRisk,
        inactivityReason,
        daysSinceSeen,
        consecutiveMissed,
        badges
      } = button.dataset;

      if (viewUserTimeline) {
        const events = [
          { date: hireDate, text: 'Joined Drowsy Vocals' },
          { date: lastPromotion, text: 'Last promotion' }
        ].filter((event) => event.date);
        viewUserTimeline.innerHTML = events.length
          ? events.map((event) => `<li><strong>${escapeHtml(event.date)}</strong> ${escapeHtml(event.text)}</li>`).join('')
          : '<li>Nothing recorded yet.</li>';
      }

      if (viewAvatar) {
        viewAvatar.innerHTML = renderAvatarHtml({ discordId, displayName, avatarUrl }, 112, false);
      }

      if (viewUserHeader) {
        viewUserHeader.style.backgroundImage = profileBackgroundUrl
          ? `linear-gradient(rgba(36, 35, 32, 0.5), rgba(36, 35, 32, 0.72)), url("${profileBackgroundUrl}")`
          : "";
        viewUserHeader.classList.toggle("has-background", Boolean(profileBackgroundUrl));
      }

      if (viewDiscordPresence) {
        const discordMember = discordMembersById.get(discordId);
        if (!discordMember) {
          viewDiscordPresence.hidden = true;
          viewDiscordPresence.textContent = "";
        } else if (discordMember.voiceChannelName) {
          const joinedAt = discordMember.voiceJoinedAt ? new Date(discordMember.voiceJoinedAt) : null;
          const duration = joinedAt && !Number.isNaN(joinedAt.getTime())
            ? Math.max(0, Math.floor((Date.now() - joinedAt.getTime()) / 60000))
            : null;
          viewDiscordPresence.hidden = false;
          const discordChannelUrl = discordMember.guildId && discordMember.voiceChannelId
            ? `discord://-/channels/${encodeURIComponent(discordMember.guildId)}/${encodeURIComponent(discordMember.voiceChannelId)}`
            : null;
          const channelContent = `<span class="material-symbols-outlined" aria-hidden="true">headset_mic</span>${escapeHtml(discordMember.voiceChannelName)}`;
          const channelMarkup = discordChannelUrl
            ? `<a class="discord-presence-channel" href="${discordChannelUrl}">${channelContent}<span class="material-symbols-outlined discord-presence-open-icon" aria-hidden="true">open_in_new</span></a>`
            : `<span class="discord-presence-channel">${channelContent}</span>`;
          viewDiscordPresence.innerHTML = `<span class="discord-presence-status"><span class="discord-presence-dot" aria-hidden="true"></span><strong>In voice chat</strong></span>${channelMarkup}${duration === null ? "" : `<span class="discord-presence-duration"><span class="material-symbols-outlined" aria-hidden="true">schedule</span>${duration < 60 ? `${duration} min` : `${Math.floor(duration / 60)}h ${duration % 60}m`}</span>`}`;
        } else {
          viewDiscordPresence.hidden = false;
          viewDiscordPresence.innerHTML = '<span class="discord-presence-dot" aria-hidden="true"></span><strong>Online on Discord</strong>';
        }
      }

      viewDisplayName.textContent = displayName || "";
      viewDiscordUser.textContent = discordUser || "";
      viewDiscordId.textContent = discordId || "";
      viewAccountType.textContent = accountType || "";
      if (viewHouse) viewHouse.textContent = house || "";
      if (viewHousePoints) viewHousePoints.textContent = housePoints || "0";
      viewShift.textContent = shift || "";
      viewActivity.textContent = activity || "";
      viewWeeksActivity.textContent = weeksActivity || "0";
      viewHireDate.textContent = hireDate || "";
      viewOnboarding.textContent = onboardingComplete ? "Complete" : "Pending";
      viewHostTraining.textContent = hostTrainingComplete ? "Complete" : "Pending";
      if (viewTimeInGrade) viewTimeInGrade.textContent = timeInGrade || "0";

      const viewUserBadgesList = document.getElementById("viewUserBadgesList");
      const awardBadgeDiscordId = document.getElementById("awardBadgeDiscordId");
      if (awardBadgeDiscordId) {
        awardBadgeDiscordId.value = discordId || "";
      }

      if (viewUserBadgesList) {
        let badgeList = [];
        try {
          badgeList = badges ? JSON.parse(badges) : [];
        } catch (e) {
          badgeList = [];
        }

        if (badgeList.length === 0) {
          viewUserBadgesList.innerHTML = '<span style="color:var(--dusty-blue-purple);font-size:0.85em;font-style:italic;">No badges earned yet.</span>';
        } else {
          viewUserBadgesList.innerHTML = badgeList.map((b) => {
            const removeBtn = b.isCustom
              ? `<button type="button" class="badge-remove-btn" onclick="removeCustomBadge('${escapeHtml(discordId)}', '${escapeHtml(b.id)}')" title="Remove badge">&times;</button>`
              : '';
            return `<div class="badge-mini-pill badge-tier-${escapeHtml(b.tier || 'common')}" title="${escapeHtml(b.name)}: ${escapeHtml(b.description)}">
              <span>${escapeHtml(b.icon || '🏅')}</span>
              <strong>${escapeHtml(b.name)}</strong>
              ${removeBtn}
            </div>`;
          }).join('');
        }
      }

      if (viewPromotionStatus) {
        if (promotionReady) {
          viewPromotionStatus.innerHTML = `<span style="color:#6ee7b7;">Ready for promotion (${timeInGrade || 0} / ${minDaysRequired || 0} days in grade)</span>`;
        } else if (minDaysRequired) {
          viewPromotionStatus.textContent = `${timeInGrade || 0} / ${minDaysRequired} days in grade required`;
        } else {
          viewPromotionStatus.textContent = `${timeInGrade || 0} days in grade (No promotion requirement)`;
        }
      }

      if (viewInactivityStatus) {
        if (inactiveRisk) {
          viewInactivityStatus.innerHTML = `<span style="color:#fca5a5;">Alert: ${escapeHtml(inactivityReason || 'Inactivity Warning')}</span>`;
        } else {
          const seenText = daysSinceSeen ? `Last seen ${daysSinceSeen}d ago` : 'Active / Recently seen';
          viewInactivityStatus.textContent = `Good standing (${seenText})`;
        }
      }

      showViewTab("profile");
      viewUserPopup.showModal();
      viewUserPopup.scrollTop = 0;
    });
  });

  closeViewUserPopup.addEventListener("click", () => {
    viewUserPopup.close();
  });
}

const addStrikePopup = document.getElementById("addStrikePopup");
const closeAddStrikePopup = document.getElementById("closeAddStrikePopup");

if (addStrikePopup && closeAddStrikePopup) {
  const strikeButtons = document.querySelectorAll(".strikeBtn");
  const strikeDiscordId = document.getElementById("strikeDiscordId");
  const strikeDisplayName = document.getElementById("strikeDisplayName");
  const strikeCount = document.getElementById("strikeCount");
  const strikeReason = document.getElementById("strikeReason");
  const manageStrikesList = document.getElementById("manageStrikesList");
  const suspensionDiscordId = document.getElementById("suspensionDiscordId");
  const suspensionButton = document.getElementById("suspensionButton");
  const suspensionForm = document.getElementById("suspensionForm");

  if (suspensionForm) {
    suspensionForm.addEventListener("submit", (event) => {
      if (!suspensionDiscordId.value) {
        suspensionDiscordId.value = strikeDiscordId.value || "";
      }
      if (!suspensionDiscordId.value) {
        event.preventDefault();
        openSitePopup({ title: "No user selected", message: "Select a user before changing account suspension.", confirmLabel: "OK", cancelLabel: "" });
      }
    });
  }

  strikeButtons.forEach((button) => {
    button.addEventListener("click", () => {
      const { discordId, displayName, strikes, suspended } = button.dataset;

      strikeDiscordId.value = discordId || "";
      strikeDisplayName.textContent = displayName || "";
      if (suspensionDiscordId) suspensionDiscordId.value = discordId || "";
      if (suspensionButton) {
        const isSuspended = suspended === "1";
        suspensionButton.innerHTML = `<span class="material-symbols-outlined">${isSuspended ? "lock_open" : "lock"}</span>${isSuspended ? "Unsuspend Account" : "Suspend Account"}`;
        suspensionButton.className = isSuspended ? "settings-btn settings-btn-primary settings-btn-sm" : "settings-btn settings-btn-danger settings-btn-sm";
      }
      strikeCount.value = "1";
      strikeReason.value = "";

      if (manageStrikesList) {
        manageStrikesList.innerHTML = "";

        let strikeList = [];
        try {
          strikeList = strikes ? JSON.parse(strikes) : [];
        } catch (error) {
          strikeList = [];
        }

        if (strikeList.length === 0) {
          const li = document.createElement("li");
          li.textContent = "No strikes on record.";
          manageStrikesList.appendChild(li);
        } else {
          strikeList.forEach((strike) => {
            const li = document.createElement("li");
            const date = strike.date ? strike.date.slice(0, 10) : "Unknown date";

            const label = document.createElement("span");
            label.textContent = `${date} - ${strike.count} strike(s): ${strike.reason}`;

            const removeButton = document.createElement("button");
            removeButton.type = "button";
            removeButton.textContent = "Remove";
            removeButton.addEventListener("click", () => {
              removeStrike(discordId, strike.id);
            });

            li.appendChild(label);
            li.appendChild(removeButton);
            manageStrikesList.appendChild(li);
          });
        }
      }

      addStrikePopup.returnValue = "";
      addStrikePopup.showModal();
    });
  });

  closeAddStrikePopup.addEventListener("click", () => {
    addStrikePopup.close();
  });
}

if (promoteUserPopup && closePromoteUserPopup) {
  const promoteButtons = document.querySelectorAll(".promoteBtn");
  const demoteButtons = document.querySelectorAll(".demoteBtn");
  const rankActionType = document.getElementById("rankActionType");
  const promoteDiscordId = document.getElementById("promoteDiscordId");
  const promoteDisplayName = document.getElementById("promoteDisplayName");
  const currentRank = document.getElementById("currentRank");
  const promoteAccountType = document.getElementById("promoteAccountType");
  const effectiveDate = document.getElementById("effectiveDate");
  const rankOrder = window.APP_RANKS || [
    "Mr. Sandman",
    "Realm God",
    "Dreamy Defender",
    "Dreamland Guard",
    "Nighty Knights",
    "Tired Esquire"
  ];

  const openRankDialog = (discordId, displayName, accountType, actionType) => {
    promoteDiscordId.value = discordId || "";
    promoteDisplayName.textContent = displayName || "";
    currentRank.value = accountType || "";
    const actionLabel = actionType === "demote" ? "Demote" : "Promote";
    document.getElementById("promoteTitle").textContent = actionLabel;
    document.getElementById("promoteSubmit").textContent = actionLabel;
    rankActionType.value = actionType;

    let targetRank = accountType || "Tired Esquire";
    const currentIndex = rankOrder.indexOf(accountType || "");
    if (actionType === "demote" && currentIndex >= 0 && currentIndex < rankOrder.length - 1) {
      targetRank = rankOrder[currentIndex + 1];
    }
    if (actionType === "promote" && currentIndex > 0) {
      targetRank = rankOrder[currentIndex - 1];
    }

    promoteAccountType.value = targetRank;
    effectiveDate.value = new Date().toISOString().slice(0, 10);

    promoteUserPopup.returnValue = "";
    promoteUserPopup.showModal();
  };

  promoteButtons.forEach((button) => {
    button.addEventListener("click", () => {
      const { discordId, displayName, accountType } = button.dataset;
      openRankDialog(discordId, displayName, accountType, "promote");
    });
  });

  demoteButtons.forEach((button) => {
    button.addEventListener("click", () => {
      const { discordId, displayName, accountType } = button.dataset;
      openRankDialog(discordId, displayName, accountType, "demote");
    });
  });

  closePromoteUserPopup.addEventListener("click", () => {
    promoteUserPopup.close();
  });
}

const rosterPlanner = document.getElementById("rosterPlanner");

if (rosterPlanner) {
  const plannerForm = document.getElementById("rosterPlanForm");
  const assignmentsInput = document.getElementById("rosterPlanAssignments");
  let draggedUser = null;

  const updateLaneCounts = () => {
    rosterPlanner.querySelectorAll(".planner-lane").forEach((lane) => {
      const count = lane.querySelectorAll(".planner-user").length;
      const countLabel = lane.querySelector(".planner-count");
      if (countLabel) countLabel.textContent = `${count} assigned`;
    });
  };

  rosterPlanner.querySelectorAll(".planner-user").forEach((user) => {
    user.addEventListener("dragstart", () => {
      draggedUser = user;
      user.classList.add("is-dragging");
    });
    user.addEventListener("dragend", () => {
      draggedUser = null;
      user.classList.remove("is-dragging");
      rosterPlanner.querySelectorAll(".planner-dropzone").forEach((zone) => zone.classList.remove("is-drag-over"));
      updateLaneCounts();
    });
  });

  rosterPlanner.querySelectorAll(".planner-dropzone").forEach((zone) => {
    zone.addEventListener("dragover", (event) => {
      event.preventDefault();
      zone.classList.add("is-drag-over");
    });
    zone.addEventListener("dragleave", () => zone.classList.remove("is-drag-over"));
    zone.addEventListener("drop", (event) => {
      event.preventDefault();
      if (draggedUser) zone.appendChild(draggedUser);
      zone.classList.remove("is-drag-over");
      updateLaneCounts();
    });
  });

  const removeDropzone = rosterPlanner.querySelector("[data-remove-dropzone]");
  if (removeDropzone) {
    removeDropzone.addEventListener("dragover", (event) => {
      event.preventDefault();
      removeDropzone.classList.add("is-drag-over");
    });
    removeDropzone.addEventListener("dragleave", () => removeDropzone.classList.remove("is-drag-over"));
    removeDropzone.addEventListener("drop", async (event) => {
      event.preventDefault();
      removeDropzone.classList.remove("is-drag-over");
      const user = draggedUser;
      if (!user) return;

      const displayName = user.querySelector("strong")?.textContent || user.dataset.discordId;
      const accepted = await openSitePopup({
        title: "Exclude from roster",
        subtitle: displayName,
        message: "Exclude this person from the planned roster?",
        confirmLabel: "Exclude",
        danger: true
      });
      if (!accepted) return;

      removeDropzone.appendChild(user);
      updateLaneCounts();
    });
  }

  plannerForm.addEventListener("submit", () => {
    const assignments = [];
    rosterPlanner.querySelectorAll(".planner-dropzone").forEach((zone) => {
      zone.querySelectorAll(".planner-user").forEach((user) => {
        assignments.push({
          discordId: user.dataset.discordId,
          accountType: zone.dataset.rank
        });
      });
    });
    if (removeDropzone) {
      removeDropzone.querySelectorAll(".planner-user").forEach((user) => {
        assignments.push({
          discordId: user.dataset.discordId,
          excluded: true
        });
      });
    }
    assignmentsInput.value = JSON.stringify(assignments);
  });
}

document.querySelectorAll(".bingo-total-input").forEach((input) => {
  let saveTimer;

  const saveTotals = () => {
    clearTimeout(saveTimer);
    const card = input.closest(".bingo-admin-card");
    const hpInput = card?.querySelector(".bingo-hp-input");
    const ccInput = card?.querySelector(".bingo-cc-input");
    if (!hpInput || !ccInput) return;

    lastLocalSaveTime = Date.now();
    lastUserInputTime = Date.now();

    fetch("/bingo/totals", {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Requested-With": "XMLHttpRequest"
      },
      body: new URLSearchParams({
        discordId: input.dataset.discordId,
        hp: hpInput.value,
        cc: ccInput.value
      })
    }).catch(() => {});
  };

  input.addEventListener("input", () => {
    lastUserInputTime = Date.now();
    clearTimeout(saveTimer);
    saveTimer = setTimeout(saveTotals, 1500);
  });

  input.addEventListener("change", saveTotals);
  input.addEventListener("blur", saveTotals);
});

const guidelinesEditToggle = document.querySelector("[data-guidelines-edit]");
const guidelinesEditor = document.querySelector(".guidelines-editor");
const guidelinesCancel = document.querySelector("[data-guidelines-cancel]");

if (guidelinesEditToggle && guidelinesEditor) {
  guidelinesEditToggle.addEventListener("click", () => {
    guidelinesEditor.hidden = false;
    guidelinesEditToggle.hidden = true;
    guidelinesEditor.querySelector("[contenteditable]")?.focus();
  });

  guidelinesCancel?.addEventListener("click", () => {
    guidelinesEditor.hidden = true;
    guidelinesEditToggle.hidden = false;
  });

  guidelinesEditor.querySelectorAll("[data-guidelines-command]").forEach((button) => {
    button.addEventListener("click", () => {
      document.execCommand(button.dataset.guidelinesCommand, false);
      guidelinesEditor.querySelector("[contenteditable]")?.focus();
    });
  });

  guidelinesEditor.querySelector("[data-guidelines-format]")?.addEventListener("change", (event) => {
    document.execCommand("formatBlock", false, event.target.value);
  });

  guidelinesEditor.querySelector("[data-guidelines-size]")?.addEventListener("change", (event) => {
    document.execCommand("fontSize", false, event.target.value);
  });

  guidelinesEditor.querySelector("[data-guidelines-color]")?.addEventListener("input", (event) => {
    document.execCommand("foreColor", false, event.target.value);
  });

  guidelinesEditor.querySelector("[data-guidelines-highlight]")?.addEventListener("input", (event) => {
    document.execCommand("hiliteColor", false, event.target.value);
  });

  guidelinesEditor.querySelector("[data-guidelines-link]")?.addEventListener("click", async () => {
    const selection = window.getSelection();
    const range = selection.rangeCount ? selection.getRangeAt(0).cloneRange() : null;
    const url = await openSitePopup({ title: "Add link", inputLabel: "Link URL", confirmLabel: "Add link" });
    if (!url) return;

    guidelinesEditor.querySelector("[contenteditable]")?.focus();
    if (range) {
      selection.removeAllRanges();
      selection.addRange(range);
    }
    document.execCommand("createLink", false, url);
  });

  guidelinesEditor.addEventListener("submit", () => {
    const editor = guidelinesEditor.querySelector("[contenteditable]");
    const content = guidelinesEditor.querySelector("[data-guidelines-content]");
    if (editor && content) content.value = editor.innerHTML;
  });
}

// EVENTS SCHEDULE TIMEZONE & LOCALIZATION
const initEventsLocalization = () => {
  const userTimezone = 'America/New_York';
  
  // Display user's timezone in header badge and form hint
  const tzEl = document.getElementById('eventsUserTimezone');
  if (tzEl) tzEl.textContent = userTimezone;

  const offsetEl = document.getElementById('eventsUserOffset');
  if (offsetEl) {
    try {
      const now = new Date();
      const shortTz = new Intl.DateTimeFormat('en-GB', { timeZone: userTimezone, timeZoneName: 'short' }).formatToParts(now).find(p => p.type === 'timeZoneName')?.value || '';
      const longTz = new Intl.DateTimeFormat('en-GB', { timeZone: userTimezone, timeZoneName: 'long' }).formatToParts(now).find(p => p.type === 'timeZoneName')?.value || '';
      const displayedTz = shortTz && !/^GMT[+-]\d/.test(shortTz) ? shortTz : (longTz || shortTz);
      offsetEl.textContent = displayedTz ? `(${displayedTz})` : '';
    } catch (_) {}
  }

  document.querySelectorAll('.form-user-tz').forEach((el) => {
    el.textContent = userTimezone;
  });

  // Localize upcoming event times
  document.querySelectorAll('.event-time-display').forEach((el) => {
    const startIso = el.dataset.eventStart;
    const endIso = el.dataset.eventEnd;
    if (!startIso) return;

    const startDate = new Date(startIso);
    if (isNaN(startDate.getTime())) return;

    const endDate = endIso ? new Date(endIso) : null;
    const now = new Date();

    const primaryEl = el.querySelector('.event-time-primary');
    const secondaryEl = el.querySelector('.event-time-secondary');
    const relativeEl = el.querySelector('.event-time-relative');

    // Localized formatted date and time in user's locale
    const startStr = startDate.toLocaleString(undefined, {
      weekday: 'short',
      month: 'short',
      day: 'numeric',
      hour: 'numeric',
      minute: '2-digit',
      timeZone: userTimezone,
      timeZoneName: 'short'
    });

    if (primaryEl) {
      primaryEl.textContent = startStr;
    }

    if (secondaryEl) {
      if (endDate && !isNaN(endDate.getTime())) {
        const sameDay = startDate.toDateString() === endDate.toDateString();
        const endStr = sameDay
          ? endDate.toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit', timeZone: userTimezone, timeZoneName: 'short' })
          : endDate.toLocaleString(undefined, { weekday: 'short', month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit', timeZone: userTimezone, timeZoneName: 'short' });
        secondaryEl.textContent = `until ${endStr}`;
      } else {
        secondaryEl.textContent = '';
      }
    }

    if (relativeEl) {
      const diffMs = startDate.getTime() - now.getTime();
      const isPast = endDate ? (now.getTime() > endDate.getTime()) : (diffMs < -7200000);
      const isLive = now.getTime() >= startDate.getTime() && (endDate ? now.getTime() <= endDate.getTime() : diffMs >= -7200000);

      if (isLive) {
        relativeEl.textContent = 'Live now';
        relativeEl.classList.add('is-live');
      } else if (isPast) {
        relativeEl.textContent = 'Concluded';
      } else {
        const diffHours = Math.floor(diffMs / (1000 * 60 * 60));
        const diffDays = Math.floor(diffMs / (1000 * 60 * 60 * 24));
        let badgeText = '';
        if (diffHours < 1) {
          const diffMins = Math.max(1, Math.floor(diffMs / (1000 * 60)));
          badgeText = `Starts in ${diffMins}m`;
        } else if (diffHours < 24) {
          badgeText = `Starts in ${diffHours}h`;
        } else {
          badgeText = `In ${diffDays} day${diffDays === 1 ? '' : 's'}`;
        }
        relativeEl.textContent = badgeText;
      }
    }
  });

  // Localize past archive times
  document.querySelectorAll('.past-event-time').forEach((el) => {
    const startIso = el.dataset.eventStart;
    if (!startIso) return;
    const startDate = new Date(startIso);
    if (!isNaN(startDate.getTime())) {
      const dateStr = startDate.toLocaleDateString(undefined, {
        month: 'short',
        day: 'numeric',
        year: 'numeric',
        timeZone: userTimezone
      });

      const eventHistoryDetails = document.getElementById('eventHistoryDetails');
      const closeEventHistoryDetails = document.getElementById('closeEventHistoryDetails');
      const editEventFromHistory = document.getElementById('editEventFromHistory');
      let selectedHistoryEditButton = null;
      document.querySelectorAll('.event-history-item').forEach((item) => {
        item.addEventListener('click', () => {
          const formatWhen = (iso) => {
            if (!iso) return 'Not provided';
            const date = new Date(iso);
            return Number.isNaN(date.getTime()) ? 'Not provided' : date.toLocaleString(undefined, {
              weekday: 'short',
              month: 'short',
              day: 'numeric',
              year: 'numeric',
              hour: 'numeric',
              minute: '2-digit',
              timeZone: userTimezone,
              timeZoneName: 'short'
            });
          };

          document.getElementById('eventHistoryCategory').textContent = item.dataset.eventCategory || 'Event';
          document.getElementById('eventHistoryTitle').textContent = item.dataset.eventTitle || 'Event';
          document.getElementById('eventHistoryWhen').textContent = item.dataset.eventEnd
            ? `${formatWhen(item.dataset.eventStart)} until ${formatWhen(item.dataset.eventEnd)}`
            : formatWhen(item.dataset.eventStart);
          document.getElementById('eventHistoryLocation').textContent = item.dataset.eventLocation || 'Not provided';
          document.getElementById('eventHistoryHost').textContent = item.dataset.eventHost || 'Not assigned';
          document.getElementById('eventHistoryCoHost').textContent = item.dataset.eventCoHost || 'Not assigned';
          document.getElementById('eventHistoryAdmin').textContent = item.dataset.eventAdmin || 'Not assigned';
          document.getElementById('eventHistoryDescription').textContent = item.dataset.eventDescription || 'No description provided.';

          selectedHistoryEditButton = item.parentElement.querySelector('.editEventBtn');
          if (eventHistoryDetails) eventHistoryDetails.showModal();
        });
      });

      closeEventHistoryDetails?.addEventListener('click', () => eventHistoryDetails?.close());
      editEventFromHistory?.addEventListener('click', () => {
        eventHistoryDetails?.close();
        selectedHistoryEditButton?.click();
      });
      const timeStr = startDate.toLocaleTimeString(undefined, {
        hour: 'numeric',
        minute: '2-digit',
        timeZone: userTimezone,
        timeZoneName: 'short'
      });
      el.textContent = `${dateStr} at ${timeStr}`;
    }
  });

  // Handle Event Creation Form: compute UTC ISO strings based on local browser date/time inputs
  const createEventForm = document.getElementById('createEventForm');
  if (createEventForm) {
    createEventForm.addEventListener('submit', () => {
      const startDateVal = document.getElementById('eventStartDate')?.value;
      const startTimeVal = document.getElementById('eventStartTime')?.value;
      const endDateVal = document.getElementById('eventEndDate')?.value;
      const endTimeVal = document.getElementById('eventEndTime')?.value;

      const parseInputToIso = (dStr, tStr) => {
        if (!dStr || !tStr) return null;
        const [y, m, d] = dStr.split('-').map(Number);
        const [h, min] = tStr.split(':').map(Number);
        if (!y || !m || !d || isNaN(h) || isNaN(min)) return null;
        const local = new Date(y, m - 1, d, h, min, 0, 0);
        return isNaN(local.getTime()) ? null : local.toISOString();
      };

      const startIso = parseInputToIso(startDateVal, startTimeVal);
      const endIso = parseInputToIso(endDateVal, endTimeVal);

      const startIsoInput = document.getElementById('eventStartIso');
      const endIsoInput = document.getElementById('eventEndIso');
      const tzInput = document.getElementById('eventClientTimezone');

      if (startIsoInput && startIso) startIsoInput.value = startIso;
      if (endIsoInput && endIso) endIsoInput.value = endIso;
      if (tzInput) tzInput.value = userTimezone;
    });
  }

  // Handle Event Editing Popup
  const editEventPopup = document.getElementById('editEventPopup');
  const closeEditEventPopup = document.getElementById('closeEditEventPopup');
  const closeEditEventCross = document.getElementById('closeEditEventCross');
  const editEventForm = document.getElementById('editEventForm');

  if (editEventPopup && editEventForm) {
    const pad = (n) => String(n).padStart(2, '0');
    const getEasternParts = (date) => {
      const parts = new Intl.DateTimeFormat('en-CA', {
        timeZone: userTimezone,
        year: 'numeric',
        month: '2-digit',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        hourCycle: 'h23'
      }).formatToParts(date);
      return Object.fromEntries(parts.filter((part) => part.type !== 'literal').map((part) => [part.type, part.value]));
    };

    document.querySelectorAll('.editEventBtn').forEach((btn) => {
      btn.addEventListener('click', () => {
        const {
          eventId,
          eventTitle,
          eventCategory,
          eventLocation,
          eventHost,
          eventCoHost,
          eventAdmin,
          eventStartIso,
          eventEndIso,
          eventDesc
        } = btn.dataset;

        editEventForm.action = `/events/${encodeURIComponent(eventId)}/update`;

        const titleInput = document.getElementById('editEventTitle');
        const catSelect = document.getElementById('editEventCategory');
        const locInput = document.getElementById('editEventLocation');
        const hostSelect = document.getElementById('editEventHost');
        const coHostSelect = document.getElementById('editEventCoHost');
        const adminSelect = document.getElementById('editEventAdmin');
        const descTextarea = document.getElementById('editEventDesc');
        const startDateInput = document.getElementById('editEventStartDate');
        const startTimeInput = document.getElementById('editEventStartTime');
        const endDateInput = document.getElementById('editEventEndDate');
        const endTimeInput = document.getElementById('editEventEndTime');

        if (titleInput) titleInput.value = eventTitle || '';
        if (catSelect) catSelect.value = eventCategory || 'Karaoke';
        if (locInput) locInput.value = eventLocation || 'Discord Stage';
        if (hostSelect) hostSelect.value = eventHost || '';
        if (coHostSelect) coHostSelect.value = eventCoHost || '';
        if (adminSelect) adminSelect.value = eventAdmin || '';
        if (descTextarea) descTextarea.value = eventDesc || '';

        if (eventStartIso) {
          const sDate = new Date(eventStartIso);
          if (!isNaN(sDate.getTime())) {
            const parts = getEasternParts(sDate);
            const y = parts.year;
            const m = parts.month;
            const d = parts.day;
            const hh = parts.hour;
            const mm = parts.minute;
            if (startDateInput) startDateInput.value = `${y}-${m}-${d}`;
            if (startTimeInput) startTimeInput.value = `${hh}:${mm}`;
          }
        }

        if (eventEndIso) {
          const eDate = new Date(eventEndIso);
          if (!isNaN(eDate.getTime())) {
            const parts = getEasternParts(eDate);
            const y = parts.year;
            const m = parts.month;
            const d = parts.day;
            const hh = parts.hour;
            const mm = parts.minute;
            if (endDateInput) endDateInput.value = `${y}-${m}-${d}`;
            if (endTimeInput) endTimeInput.value = `${hh}:${mm}`;
          }
        } else {
          if (endDateInput) endDateInput.value = '';
          if (endTimeInput) endTimeInput.value = '';
        }

        editEventPopup.returnValue = '';
        editEventPopup.showModal();
      });
    });

    closeEditEventPopup?.addEventListener('click', () => editEventPopup.close());
    closeEditEventCross?.addEventListener('click', () => editEventPopup.close());

    editEventForm.addEventListener('submit', () => {
      const startDateVal = document.getElementById('editEventStartDate')?.value;
      const startTimeVal = document.getElementById('editEventStartTime')?.value;
      const endDateVal = document.getElementById('editEventEndDate')?.value;
      const endTimeVal = document.getElementById('editEventEndTime')?.value;

      const parseInputToIso = (dStr, tStr) => {
        if (!dStr || !tStr) return null;
        const [y, m, d] = dStr.split('-').map(Number);
        const [h, min] = tStr.split(':').map(Number);
        if (!y || !m || !d || isNaN(h) || isNaN(min)) return null;
        const local = new Date(y, m - 1, d, h, min, 0, 0);
        return isNaN(local.getTime()) ? null : local.toISOString();
      };

      const startIso = parseInputToIso(startDateVal, startTimeVal);
      const endIso = parseInputToIso(endDateVal, endTimeVal);

      const startIsoInput = document.getElementById('editEventStartIso');
      const endIsoInput = document.getElementById('editEventEndIso');
      const tzInput = document.getElementById('editEventClientTimezone');

      if (startIsoInput && startIso) startIsoInput.value = startIso;
      if (endIsoInput && endIso) endIsoInput.value = endIso;
      if (tzInput) tzInput.value = userTimezone;
    });
  }
};

initEventsLocalization();
