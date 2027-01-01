/* garden docs: progressive enhancement (vanilla JS, zero dependencies) */
(function () {
  "use strict";

  // 1. Theme toggle (respects prefers-color-scheme until user overrides)
  var root = document.documentElement;
  var themeBtn = document.querySelector("[data-theme-toggle]");
  var storageKey = "garden-docs-theme";

  var getEffectiveTheme = function () {
    return root.getAttribute("data-theme") === "dark" ? "dark" : "light";
  };

  try {
    var saved = localStorage.getItem(storageKey);
    if (saved === "dark" || saved === "light") {
      root.setAttribute("data-theme", saved);
    }
  } catch (_) {}

  if (themeBtn) {
    var syncThemeBtn = function () {
      var isDark = getEffectiveTheme() === "dark";
      themeBtn.setAttribute("aria-pressed", String(isDark));
      themeBtn.setAttribute("aria-label", isDark ? "Switch to light theme" : "Switch to dark theme");
      themeBtn.setAttribute("title", isDark ? "Switch to light theme" : "Switch to dark theme");
    };
    syncThemeBtn();

    themeBtn.addEventListener("click", function () {
      var next = getEffectiveTheme() === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      try {
        localStorage.setItem(storageKey, next);
      } catch (_) {}
      syncThemeBtn();
    });
  }

  // 2. Mobile sidebar drawer
  var menuBtn = document.querySelector("[data-menu-toggle]");
  var sidebar = document.querySelector("[data-sidebar]");
  var backdrop = document.querySelector("[data-sidebar-backdrop]");

  if (menuBtn && sidebar) {
    var setSidebarOpen = function (open) {
      menuBtn.setAttribute("aria-expanded", String(open));
      sidebar.classList.toggle("is-open", open);
      if (backdrop) backdrop.classList.toggle("is-open", open);
    };

    menuBtn.addEventListener("click", function () {
      var isOpen = menuBtn.getAttribute("aria-expanded") === "true";
      setSidebarOpen(!isOpen);
    });

    if (backdrop) {
      backdrop.addEventListener("click", function () {
        setSidebarOpen(false);
        menuBtn.focus();
      });
    }

    sidebar.addEventListener("click", function (e) {
      if (e.target.closest("a")) {
        setSidebarOpen(false);
      }
    });

    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && sidebar.classList.contains("is-open")) {
        setSidebarOpen(false);
        menuBtn.focus();
      }
    });
  }

  // 3. Active TOC scrollspy
  var tocLinks = Array.prototype.slice.call(document.querySelectorAll(".toc-list a[href^='#']"));
  if (tocLinks.length > 0 && "IntersectionObserver" in window) {
    var sections = [];
    tocLinks.forEach(function (link) {
      var id = link.getAttribute("href").slice(1);
      var target = document.getElementById(id);
      if (target) sections.push({ id: id, el: target, link: link });
    });

    if (sections.length > 0) {
      var setActive = function (id) {
        tocLinks.forEach(function (l) {
          var active = l.getAttribute("href") === "#" + id;
          l.classList.toggle("is-active", active);
          if (active) {
            l.setAttribute("aria-current", "location");
          } else {
            l.removeAttribute("aria-current");
          }
        });
      };

      var observer = new IntersectionObserver(
        function (entries) {
          entries.forEach(function (entry) {
            if (entry.isIntersecting) {
              setActive(entry.target.id);
            }
          });
        },
        { rootMargin: "-80px 0px -65% 0px", threshold: 0 }
      );

      sections.forEach(function (s) {
        observer.observe(s.el);
      });
      setActive(sections[0].id);
    }
  }

  // 4. Keyboard-accessible tab switchers
  document.querySelectorAll("[data-tabs]").forEach(function (container) {
    var buttons = Array.prototype.slice.call(container.querySelectorAll("[role='tab']"));
    var panels = Array.prototype.slice.call(container.querySelectorAll("[role='tabpanel']"));

    var activate = function (btn, focusBtn) {
      var targetId = btn.getAttribute("aria-controls");
      buttons.forEach(function (b) {
        var selected = b === btn;
        b.setAttribute("aria-selected", String(selected));
        b.setAttribute("tabindex", selected ? "0" : "-1");
      });
      panels.forEach(function (p) {
        p.classList.toggle("is-hidden", p.id !== targetId);
      });
      if (focusBtn) btn.focus();
    };

    buttons.forEach(function (btn, idx) {
      var selected = btn.getAttribute("aria-selected") === "true";
      btn.setAttribute("tabindex", selected ? "0" : "-1");

      btn.addEventListener("click", function () {
        activate(btn, false);
      });

      btn.addEventListener("keydown", function (e) {
        var nextIdx = null;
        if (e.key === "ArrowRight") nextIdx = (idx + 1) % buttons.length;
        else if (e.key === "ArrowLeft") nextIdx = (idx - 1 + buttons.length) % buttons.length;
        else if (e.key === "Home") nextIdx = 0;
        else if (e.key === "End") nextIdx = buttons.length - 1;
        if (nextIdx !== null) {
          e.preventDefault();
          activate(buttons[nextIdx], true);
        }
      });
    });
  });

  // 5. Copy-to-clipboard for install bars and code blocks
  var liveRegion = document.createElement("div");
  liveRegion.className = "sr-only";
  liveRegion.setAttribute("aria-live", "polite");
  document.body.appendChild(liveRegion);

  var copyText = function (text, btn) {
    var done = function () {
      var original = btn.textContent;
      btn.textContent = "Copied";
      btn.classList.add("is-copied");
      liveRegion.textContent = "Copied to clipboard";
      window.setTimeout(function () {
        btn.textContent = original;
        btn.classList.remove("is-copied");
      }, 1600);
    };

    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, function () {});
    }
  };

  document.querySelectorAll("[data-copy]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      copyText(btn.getAttribute("data-copy") || "", btn);
    });
  });

  document.querySelectorAll("pre").forEach(function (pre) {
    if (pre.parentElement && pre.parentElement.classList.contains("pre-wrap")) return;

    var btn = document.createElement("button");
    btn.type = "button";
    btn.className = "copy-btn";
    btn.textContent = "Copy";
    btn.setAttribute("aria-label", "Copy code block");
    btn.addEventListener("click", function () {
      copyText(pre.textContent || "", btn);
    });

    var panel = pre.closest(".code-panel");
    var panelHead = panel ? panel.querySelector(".code-panel-head") : null;
    if (panelHead) {
      panelHead.appendChild(btn);
      return;
    }

    var wrap = document.createElement("div");
    wrap.className = "pre-wrap";
    pre.parentNode.insertBefore(wrap, pre);
    wrap.appendChild(pre);
    wrap.appendChild(btn);
  });

  // 6. Responsive table labels for stacked mobile layout
  document.querySelectorAll("table").forEach(function (table) {
    var headers = Array.prototype.slice.call(table.querySelectorAll("thead th")).map(function (th) {
      return (th.textContent || "").trim();
    });
    if (headers.length === 0) return;
    table.querySelectorAll("tbody tr").forEach(function (row) {
      Array.prototype.slice.call(row.querySelectorAll("td")).forEach(function (td, i) {
        if (headers[i]) td.setAttribute("data-label", headers[i]);
      });
    });
  });

  // 7. Section heading permalink anchors
  document.querySelectorAll("section[id] > h2").forEach(function (h2) {
    var id = h2.parentElement && h2.parentElement.id;
    if (!id || h2.querySelector(".heading-anchor")) return;
    var a = document.createElement("a");
    a.className = "heading-anchor";
    a.href = "#" + id;
    a.textContent = "#";
    a.setAttribute("aria-label", "Link to section " + (h2.textContent || "").trim());
    h2.appendChild(a);
  });
})();
