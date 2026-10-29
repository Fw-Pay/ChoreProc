// ChoreProc frontend: calls the Flask API and displays the results.
// Security note (threat T04): data from the API is always shown with textContent,
// never innerHTML, so a chore title containing <script> is displayed as text, not run.

const state = { userId: "", households: [], current: null, dayOffset: 0, members: [] };
const $ = (id) => document.getElementById(id);

// ---------- API helper ----------
async function api(path, options = {}) {
  const res = await fetch("/api" + path, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      "X-User-Id": state.userId,          // Phase 2 replaces this with a Cognito login token
      ...(options.headers || {}),
    },
    body: options.body ? JSON.stringify(options.body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || "Something went wrong");
  return data;
}

function show(text, kind = "ok") {
  const el = $("message");
  el.textContent = text;
  el.className = "message " + kind;
  el.hidden = false;
  clearTimeout(show.timer);
  show.timer = setTimeout(() => (el.hidden = true), 4000);
}

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function isoDate(offset) {
  const d = new Date();
  d.setDate(d.getDate() + offset);
  return d.toLocaleDateString("en-CA");   // YYYY-MM-DD in local time
}

function formData(form) {
  return Object.fromEntries(new FormData(form).entries());
}

// ---------- users ----------
async function loadUsers(selectId) {
  const users = await api("/users");
  const select = $("user-select");
  select.replaceChildren(new Option("Choose a user…", ""));
  users.forEach((u) => select.add(new Option(u.name, u.id)));
  if (selectId) select.value = String(selectId);
}

$("user-select").addEventListener("change", (e) => {
  state.userId = e.target.value;
  state.current = null;
  $("household").hidden = true;
  loadHouseholds();
});

$("signup-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const user = await api("/users", { method: "POST", body: formData(e.target) });
    e.target.reset();
    state.userId = String(user.id);
    await loadUsers(user.id);
    await loadHouseholds();
    show(`Welcome, ${user.name}! Create a home or ask an owner to add you.`);
  } catch (err) { show(err.message, "error"); }
});

// ---------- households ----------
async function loadHouseholds() {
  if (!state.userId) { $("households").hidden = true; return; }
  try {
    state.households = await api("/my/households");
  } catch (err) { show(err.message, "error"); return; }
  $("households").hidden = false;
  const list = $("household-list");
  list.replaceChildren();
  if (state.households.length === 0) list.append(el("li", "You aren't in any homes yet.", "hint"));
  state.households.forEach((h) => {
    const btn = el("button", `${h.name}`);
    btn.type = "button";
    btn.append(el("span", h.role, "badge"));
    if (state.current && state.current.id === h.id) btn.classList.add("active");
    btn.addEventListener("click", () => openHousehold(h));
    const li = el("li"); li.append(btn); list.append(li);
  });
}

$("household-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const h = await api("/households", { method: "POST", body: formData(e.target) });
    e.target.reset();
    await loadHouseholds();
    openHousehold(h);
    show(`Created ${h.name}. You are its owner.`);
  } catch (err) { show(err.message, "error"); }
});

async function openHousehold(h) {
  state.current = h;
  $("household").hidden = false;
  $("household-title").textContent = `${h.name} (${h.type === "house" ? "House" : "Shared apartment"})`;
  // Owner-only forms are hidden for members. This is only for convenience:
  // the real check must happen in the API (threats T03 and T12, Phase 3).
  document.querySelectorAll(".owner-only").forEach((f) => (f.hidden = h.role !== "owner"));
  $("chore-form").due_date.value = isoDate(state.dayOffset);
  await loadHouseholds();
  await loadMembers();
  await loadChores();
}

// ---------- members ----------
async function loadMembers() {
  state.members = await api(`/households/${state.current.id}/members`);
  const list = $("member-list");
  list.replaceChildren();
  state.members.forEach((m) => {
    const li = el("li", m.name);
    li.append(el("span", m.role, "badge"));
    list.append(li);
  });
  const assign = $("assign-select");
  assign.replaceChildren(new Option("Unassigned", ""));
  state.members.forEach((m) => assign.add(new Option(`Assign to ${m.name}`, m.id)));
}

$("member-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const m = await api(`/households/${state.current.id}/members`, { method: "POST", body: formData(e.target) });
    e.target.reset();
    await loadMembers();
    show(`Added ${m.name} as ${m.role}.`);
  } catch (err) { show(err.message, "error"); }
});

// ---------- chores ----------
async function loadChores() {
  const day = isoDate(state.dayOffset);
  const chores = await api(`/households/${state.current.id}/chores?date=${day}`);
  const mine = chores.filter((c) => String(c.assigned_to) === state.userId);
  const left = mine.filter((c) => c.status !== "done").length;
  const label = state.dayOffset === 0 ? "today" : "tomorrow";
  $("chore-summary").textContent =
    `${chores.length} chore${chores.length === 1 ? "" : "s"} ${label}. ` +
    `You have ${left} of ${mine.length} left.`;

  const list = $("chore-list");
  list.replaceChildren();
  chores.forEach((c) => {
    const li = el("li", null, c.status === "done" ? "done" : "");
    const info = el("div");
    info.append(el("div", c.title, "title"));
    info.append(el("div", c.assigned_name ? `Assigned to ${c.assigned_name}` : "Unassigned", "meta"));
    if (c.instructions) info.append(el("div", c.instructions, "instructions"));
    li.append(info);
    if (c.status !== "done" && (String(c.assigned_to) === state.userId || state.current.role === "owner")) {
      const btn = el("button", "Mark done");
      btn.type = "button";
      btn.addEventListener("click", () => markDone(c.id));
      li.append(btn);
    } else if (c.status === "done") {
      li.append(el("span", "Done ✓", "badge"));
    }
    list.append(li);
  });
}

async function markDone(id) {
  try {
    await api(`/chores/${id}/done`, { method: "POST" });
    await loadChores();
    show("Nice work! Chore marked done.");
  } catch (err) { show(err.message, "error"); }
}

$("chore-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const data = formData(e.target);
  data.assigned_to = data.assigned_to ? Number(data.assigned_to) : null;
  try {
    await api(`/households/${state.current.id}/chores`, { method: "POST", body: data });
    e.target.reset();
    e.target.due_date.value = isoDate(state.dayOffset);
    await loadChores();
    show("Chore added.");
  } catch (err) { show(err.message, "error"); }
});

document.querySelectorAll(".day-tabs button").forEach((btn) =>
  btn.addEventListener("click", () => {
    document.querySelectorAll(".day-tabs button").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    state.dayOffset = Number(btn.dataset.day);
    $("chore-form").due_date.value = isoDate(state.dayOffset);
    loadChores();
  }));

loadUsers().catch(() => show("Can't reach the API. Is the Flask server running?", "error"));
