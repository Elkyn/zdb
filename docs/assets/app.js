// Hemefox documentation
(() => {
  const root = document.documentElement;

  const safeGetStorage = (key) => {
    try {
      return window.localStorage.getItem(key);
    } catch {
      return null;
    }
  };

  const safeSetStorage = (key, value) => {
    try {
      window.localStorage.setItem(key, value);
    } catch {
      // Storage may be blocked in restricted/sandboxed browsing contexts
    }
  };

  // Theme initialization (matches inline FOUC-prevention script)
  const savedTheme = safeGetStorage("hemefox-theme");
  if (savedTheme === "light" || savedTheme === "dark") {
    root.setAttribute("data-theme", savedTheme);
  } else if (!root.getAttribute("data-theme")) {
    const prefersLight =
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-color-scheme: light)").matches;
    root.setAttribute("data-theme", prefersLight ? "light" : "dark");
  }

  // Theme toggle
  const themeBtn = document.getElementById("theme-toggle");
  const updateThemeLabel = () => {
    if (!themeBtn) return;
    const isLight = root.getAttribute("data-theme") === "light";
    themeBtn.textContent = isLight ? "Dark" : "Light";
    themeBtn.setAttribute("aria-label", isLight ? "Switch to dark theme" : "Switch to light theme");
  };
  updateThemeLabel();
  themeBtn?.addEventListener("click", () => {
    const next = root.getAttribute("data-theme") === "light" ? "dark" : "light";
    root.setAttribute("data-theme", next);
    safeSetStorage("hemefox-theme", next);
    updateThemeLabel();
  });

  const tasks = [...document.querySelectorAll("[data-record]")];
  for (const box of tasks) {
    box.addEventListener("change", () => {
      document.getElementById("task-count").textContent = tasks.filter(t => !t.checked).length + " open";
      document.getElementById("example-method").textContent = "Patch";
      document.getElementById("change-path").textContent = "/projects/atlas/tasks/" + box.dataset.record;
      document.querySelector("#change-code b").textContent = String(box.checked);
    });
  }

  // Code samples
  document.querySelectorAll(".copy-btn").forEach((btn) => {
    let resetTimer = null;
    const defaultLabel = btn.textContent || "Copy";
    btn.addEventListener("click", async () => {
      let text = btn.getAttribute("data-copy");
      if (!text) {
        const wrap = btn.closest(".code-wrap, .cmd-bar, .hero-terminal");
        const codeEl = wrap?.querySelector("pre, code");
        text = codeEl?.textContent?.trim() ?? "";
      }
      if (!text) return;
      if (resetTimer !== null) {
        clearTimeout(resetTimer);
        resetTimer = null;
      }
      try {
        await navigator.clipboard.writeText(text);
        btn.textContent = "Copied";
        btn.classList.add("copied");
        resetTimer = setTimeout(() => {
          btn.textContent = defaultLabel;
          btn.classList.remove("copied");
          resetTimer = null;
        }, 1500);
      } catch {
        btn.textContent = "Copy failed";
        btn.classList.remove("copied");
        resetTimer = setTimeout(() => {
          btn.textContent = defaultLabel;
          resetTimer = null;
        }, 1500);
      }
    });
  });

  // Generic Tab Groups: [data-tab-group] with full ARIA & keyboard navigation
  document.querySelectorAll("[data-tab-group]").forEach((group, groupIdx) => {
    const buttons = Array.from(group.querySelectorAll("[data-tab]"));
    const panels = Array.from(group.querySelectorAll("[data-panel]"));

    buttons.forEach((btn, idx) => {
      const target = btn.getAttribute("data-tab") || `tab-${idx}`;
      if (!btn.id) btn.id = `tab-${groupIdx}-${target}`;
      const panel = panels.find((p) => p.getAttribute("data-panel") === target);
      if (panel) {
        if (!panel.id) panel.id = `panel-${groupIdx}-${target}`;
        btn.setAttribute("aria-controls", panel.id);
        panel.setAttribute("role", "tabpanel");
        panel.setAttribute("aria-labelledby", btn.id);
        panel.setAttribute("tabindex", "0");
      }
      const isActive = btn.classList.contains("active");
      btn.setAttribute("aria-selected", String(isActive));
      btn.setAttribute("tabindex", isActive ? "0" : "-1");
    });

    const activateTab = (btn, shouldFocus = false) => {
      const target = btn.getAttribute("data-tab");
      buttons.forEach((b) => {
        const active = b === btn;
        b.classList.toggle("active", active);
        b.setAttribute("aria-selected", String(active));
        b.setAttribute("tabindex", active ? "0" : "-1");
      });
      panels.forEach((p) => {
        const active = p.getAttribute("data-panel") === target;
        p.classList.toggle("active", active);
      });
      if (shouldFocus) btn.focus();
    };

    buttons.forEach((btn, idx) => {
      btn.addEventListener("click", () => activateTab(btn, false));
      btn.addEventListener("keydown", (e) => {
        if (e.key === "ArrowRight") {
          e.preventDefault();
          activateTab(buttons[(idx + 1) % buttons.length], true);
        } else if (e.key === "ArrowLeft") {
          e.preventDefault();
          activateTab(buttons[(idx - 1 + buttons.length) % buttons.length], true);
        } else if (e.key === "Home") {
          e.preventDefault();
          activateTab(buttons[0], true);
        } else if (e.key === "End") {
          e.preventDefault();
          activateTab(buttons[buttons.length - 1], true);
        }
      });
    });
  });

  // Mobile nav drawer on index.html
  const indexMenuBtn = document.getElementById("index-menu-toggle");
  const indexMobileNav = document.getElementById("index-mobile-nav");
  if (indexMenuBtn && indexMobileNav) {
    const indexMobileMq =
      typeof window.matchMedia === "function" ? window.matchMedia("(max-width: 780px)") : null;

    const setIndexNavOpen = (open, restoreFocus = false) => {
      indexMobileNav.classList.toggle("open", open);
      indexMobileNav.hidden = !open;
      indexMobileNav.inert = !open;
      indexMenuBtn.setAttribute("aria-expanded", String(open));
      if (!open && restoreFocus) indexMenuBtn.focus();
    };

    setIndexNavOpen(false);
    indexMenuBtn.addEventListener("click", () => {
      const isOpen = indexMobileNav.classList.contains("open");
      setIndexNavOpen(!isOpen);
    });
    indexMobileNav.querySelectorAll("a").forEach((link) => {
      link.addEventListener("click", () => setIndexNavOpen(false));
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && indexMobileNav.classList.contains("open")) {
        setIndexNavOpen(false, true);
      }
    });
    document.addEventListener("click", (e) => {
      if (
        indexMobileNav.classList.contains("open") &&
        !indexMobileNav.contains(e.target) &&
        !indexMenuBtn.contains(e.target)
      ) {
        setIndexNavOpen(false);
      }
    });
    indexMobileMq?.addEventListener("change", (e) => {
      if (!e.matches) {
        setIndexNavOpen(false);
      }
    });
  }

  // Mobile sidebar drawer on docs.html
  const menuBtn = document.getElementById("mobile-menu-toggle");
  const sidebar = document.getElementById("docs-sidebar");
  if (menuBtn && sidebar) {
    const mobileMq =
      typeof window.matchMedia === "function" ? window.matchMedia("(max-width: 780px)") : null;

    let backdrop = document.getElementById("docs-drawer-backdrop");
    if (!backdrop) {
      backdrop = document.createElement("div");
      backdrop.id = "docs-drawer-backdrop";
      backdrop.className = "drawer-backdrop";
      backdrop.setAttribute("aria-hidden", "true");
      document.body.appendChild(backdrop);
    }

    const syncSidebarState = (open, restoreFocus = false) => {
      const isMobile = mobileMq ? mobileMq.matches : false;
      const effectiveOpen = isMobile ? open : false;
      sidebar.classList.toggle("open", effectiveOpen);
      backdrop.classList.toggle("open", effectiveOpen);
      menuBtn.setAttribute("aria-expanded", String(effectiveOpen));
      sidebar.inert = isMobile && !effectiveOpen;
      if (effectiveOpen) {
        const focusTarget =
          sidebar.querySelector("#docs-search") ||
          sidebar.querySelector('a[href], button:not([disabled]), input:not([disabled])');
        focusTarget?.focus();
      } else if (restoreFocus && isMobile) {
        menuBtn.focus();
      }
    };

    syncSidebarState(false);

    menuBtn.addEventListener("click", () => {
      syncSidebarState(!sidebar.classList.contains("open"));
    });
    backdrop.addEventListener("click", () => syncSidebarState(false));
    sidebar.querySelectorAll("a").forEach((link) => {
      link.addEventListener("click", () => syncSidebarState(false));
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && sidebar.classList.contains("open")) {
        syncSidebarState(false, true);
      }
    });
    mobileMq?.addEventListener("change", () => syncSidebarState(false));
  }

  // Docs full-text instant search over headings, body text, flags, tables, and code blocks
  const searchInput = document.getElementById("docs-search");
  if (searchInput && sidebar) {
    const groups = Array.from(sidebar.querySelectorAll(".sidebar-group"));
    const statusEl = document.getElementById("docs-search-status");
    const emptyEl = document.getElementById("docs-search-empty");

    const buildSectionText = (href) => {
      if (!href || !href.startsWith("#")) return "";
      const id = href.slice(1);
      const target = document.getElementById(id);
      if (!target) return "";
      if (target.tagName.toLowerCase() === "section") {
        return (target.textContent || "").replace(/\s+/g, " ").toLowerCase();
      }
      // Sub-heading inside a section (e.g. #studio): collect text until next h2/h3 or end of section
      let text = (target.textContent || "") + " ";
      let sib = target.nextElementSibling;
      while (sib && !/^H[1-3]$/.test(sib.tagName)) {
        text += (sib.textContent || "") + " ";
        sib = sib.nextElementSibling;
      }
      return text.replace(/\s+/g, " ").toLowerCase();
    };

    const indexedItems = [];
    groups.forEach((group) => {
      group.querySelectorAll("li").forEach((li) => {
        const link = li.querySelector("a");
        const label = (link?.textContent || "").toLowerCase();
        const body = buildSectionText(link?.getAttribute("href") || "");
        indexedItems.push({ group, li, link, corpus: `${label} ${body}` });
      });
    });

    const runSearch = () => {
      const raw = searchInput.value.trim().toLowerCase();
      const tokens = raw ? raw.split(/\s+/).filter(Boolean) : [];
      let totalMatches = 0;

      groups.forEach((g) => {
        let groupVisible = 0;
        indexedItems
          .filter((item) => item.group === g)
          .forEach(({ li, link, corpus }) => {
            const match = tokens.length === 0 || tokens.every((tok) => corpus.includes(tok));
            li.style.display = match ? "" : "none";
            link?.classList.toggle("search-hit", tokens.length > 0 && match);
            if (match) {
              groupVisible += 1;
              totalMatches += 1;
            }
          });
        g.style.display = groupVisible > 0 ? "" : "none";
      });

      if (statusEl) {
        if (tokens.length === 0) {
          statusEl.textContent = "";
        } else {
          statusEl.textContent =
            totalMatches === 1 ? "1 matching section" : `${totalMatches} matching sections`;
        }
      }
      if (emptyEl) {
        emptyEl.hidden = tokens.length === 0 || totalMatches > 0;
      }
    };

    searchInput.addEventListener("input", runSearch);
  }

  // Keep scrolling available from the keyboard, including for tables in hidden tabs.
  const tables = document.querySelectorAll(".table-wrap");
  if (tables.length && typeof ResizeObserver !== "undefined") {
    const hints = new Map();
    const observer = new ResizeObserver(entries => {
      for (const { target } of entries) {
        const wide = target.clientWidth > 0 && target.scrollWidth > target.clientWidth + 1;
        hints.get(target).hidden = !wide;
        target.tabIndex = wide ? 0 : -1;
      }
    });
    for (const table of tables) {
      const hint = document.createElement("div");
      hint.className = "table-hint";
      hint.textContent = "Scroll sideways for more columns →";
      hint.hidden = true;
      table.before(hint);
      hints.set(table, hint);
      observer.observe(table);
    }
  }

  // Highlight the heading at the top of the reading area, even in long sections.
  const targets = [...document.querySelectorAll(".docs-main section[id], .docs-main h2[id], .docs-main h3[id]")];
  if (targets.length) {
    const links = [".sidebar-nav", ".docs-toc"].map(nav =>
      new Map([...document.querySelectorAll(nav + ' a[href^="#"]')].map(a => [a.hash.slice(1), a]))
    );
    let previous, scheduled = false;
    function highlight() {
      scheduled = false;
      const top = parseFloat(getComputedStyle(root).scrollPaddingTop) + 8;
      const target = targets.findLast(el => el.getBoundingClientRect().top <= top) ?? targets[0];
      if (previous === target) return;
      previous = target;
      for (const nav of links) {
        const active = nav.get(target.id) ?? nav.get(target.closest("section[id]")?.id);
        for (const a of nav.values()) {
          a.classList.toggle("active", a === active);
          if (a === active) a.setAttribute("aria-current", "location");
          else a.removeAttribute("aria-current");
        }
      }
    }
    function schedule() {
      if (!scheduled) requestAnimationFrame(highlight);
      scheduled = true;
    }
    highlight();
    window.addEventListener("scroll", schedule, { passive: true });
    window.addEventListener("resize", schedule);
  }
})();
