// ZDB GitHub Pages — Zero-Dependency Interactive Helpers
(() => {
  const root = document.documentElement;
  const savedTheme = localStorage.getItem("zdb-theme");
  if (savedTheme === "light" || savedTheme === "dark") {
    root.setAttribute("data-theme", savedTheme);
  }

  // Theme toggle
  const themeBtn = document.getElementById("theme-toggle");
  const updateThemeLabel = () => {
    if (!themeBtn) return;
    const isLight = root.getAttribute("data-theme") === "light";
    themeBtn.textContent = isLight ? "☾ Dark" : "☀ Light";
    themeBtn.setAttribute("aria-label", isLight ? "Switch to dark theme" : "Switch to light theme");
  };
  updateThemeLabel();
  themeBtn?.addEventListener("click", () => {
    const next = root.getAttribute("data-theme") === "light" ? "dark" : "light";
    root.setAttribute("data-theme", next);
    localStorage.setItem("zdb-theme", next);
    updateThemeLabel();
  });

  // Copy buttons for every .copy-btn[data-copy] or inside .code-wrap / .cmd-bar
  document.querySelectorAll(".copy-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      let text = btn.getAttribute("data-copy");
      if (!text) {
        const wrap = btn.closest(".code-wrap, .cmd-bar");
        const codeEl = wrap?.querySelector("pre, code");
        text = codeEl?.textContent?.trim() ?? "";
      }
      if (!text) return;
      try {
        await navigator.clipboard.writeText(text);
        const prev = btn.textContent;
        btn.textContent = "Copied!";
        btn.classList.add("copied");
        setTimeout(() => {
          btn.textContent = prev;
          btn.classList.remove("copied");
        }, 1500);
      } catch {
        btn.textContent = "Copy failed";
      }
    });
  });

  // Generic Tab Groups: [data-tab-group]
  document.querySelectorAll("[data-tab-group]").forEach((group) => {
    const buttons = group.querySelectorAll("[data-tab]");
    const panels = group.querySelectorAll("[data-panel]");
    buttons.forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.getAttribute("data-tab");
        buttons.forEach((b) => {
          const active = b === btn;
          b.classList.toggle("active", active);
          b.setAttribute("aria-selected", String(active));
        });
        panels.forEach((p) => {
          p.classList.toggle("active", p.getAttribute("data-panel") === target);
        });
      });
    });
  });

  // Mobile sidebar drawer on docs.html
  const menuBtn = document.getElementById("mobile-menu-toggle");
  const sidebar = document.getElementById("docs-sidebar");
  menuBtn?.addEventListener("click", () => {
    sidebar?.classList.toggle("open");
  });
  sidebar?.querySelectorAll("a").forEach((link) => {
    link.addEventListener("click", () => sidebar.classList.remove("open"));
  });

  // Docs instant search filter
  const searchInput = document.getElementById("docs-search");
  if (searchInput && sidebar) {
    const groups = sidebar.querySelectorAll(".sidebar-group");
    searchInput.addEventListener("input", () => {
      const q = searchInput.value.trim().toLowerCase();
      groups.forEach((g) => {
        let visible = 0;
        g.querySelectorAll("li").forEach((li) => {
          const text = (li.textContent || "").toLowerCase();
          const match = !q || text.includes(q);
          li.style.display = match ? "" : "none";
          if (match) visible += 1;
        });
        g.style.display = visible > 0 ? "" : "none";
      });
    });
  }

  // Scrollspy for docs.html sidebar & right TOC
  const sections = Array.from(document.querySelectorAll(".docs-main section[id]"));
  if (sections.length > 0) {
    const navLinks = Array.from(document.querySelectorAll(".sidebar-nav a, .docs-toc a"));
    const setActive = (id) => {
      navLinks.forEach((a) => {
        a.classList.toggle("active", a.getAttribute("href") === `#${id}`);
      });
    };
    const observer = new IntersectionObserver(
      (entries) => {
        const visible = entries
          .filter((e) => e.isIntersecting)
          .sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top);
        if (visible.length > 0) {
          setActive(visible[0].target.id);
        }
      },
      { rootMargin: "-76px 0px -65% 0px", threshold: 0.01 },
    );
    sections.forEach((s) => observer.observe(s));
  }
})();
