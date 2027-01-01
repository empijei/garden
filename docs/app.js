/* garden docs — progressive enhancement (zero dependencies) */
(function () {
  "use strict";

  // 1. Mobile navigation toggle
  var menuBtn = document.querySelector("[data-menu-toggle]");
  var mobileNav = document.querySelector("[data-mobile-nav]");
  if (menuBtn && mobileNav) {
    menuBtn.addEventListener("click", function () {
      var expanded = menuBtn.getAttribute("aria-expanded") === "true";
      menuBtn.setAttribute("aria-expanded", String(!expanded));
      mobileNav.classList.toggle("is-open", !expanded);
    });
    mobileNav.addEventListener("click", function (e) {
      if (e.target.closest("a")) {
        menuBtn.setAttribute("aria-expanded", "false");
        mobileNav.classList.remove("is-open");
      }
    });
  }

  // 2. Copy-to-clipboard buttons for code cards
  function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text);
    }
    return new Promise(function (resolve, reject) {
      var ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.left = "-9999px";
      document.body.appendChild(ta);
      ta.select();
      try {
        document.execCommand("copy");
        resolve();
      } catch (err) {
        reject(err);
      } finally {
        document.body.removeChild(ta);
      }
    });
  }

  document.querySelectorAll(".code-card").forEach(function (card) {
    var codeEl = card.querySelector("pre code");
    var header = card.querySelector(".code-header");
    if (!codeEl || !header || header.querySelector(".copy-btn")) return;

    var btn = document.createElement("button");
    btn.type = "button";
    btn.className = "copy-btn";
    btn.textContent = "Copy";
    btn.setAttribute("aria-label", "Copy code snippet");

    btn.addEventListener("click", function () {
      copyText(codeEl.textContent.replace(/\n$/, ""))
        .then(function () {
          btn.textContent = "Copied";
          btn.classList.add("is-copied");
          setTimeout(function () {
            btn.textContent = "Copy";
            btn.classList.remove("is-copied");
          }, 1600);
        })
        .catch(function () {
          btn.textContent = "Failed";
          setTimeout(function () {
            btn.textContent = "Copy";
          }, 1600);
        });
    });

    header.appendChild(btn);
  });

  // 3. Active TOC scrollspy
  var tocLinks = Array.prototype.slice.call(document.querySelectorAll(".toc-list a[href^='#']"));
  if (tocLinks.length > 0 && "IntersectionObserver" in window) {
    var sections = [];
    tocLinks.forEach(function (link) {
      var id = link.getAttribute("href").slice(1);
      var target = document.getElementById(id);
      if (target) sections.push({ id: id, el: target, link: link });
    });

    var setActive = function (id) {
      tocLinks.forEach(function (l) {
        l.classList.toggle("is-active", l.getAttribute("href") === "#" + id);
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
      { rootMargin: "-90px 0px -65% 0px", threshold: 0 }
    );

    sections.forEach(function (s) {
      observer.observe(s.el);
    });
    setActive(sections[0].id);
  }

  // 4. Interactive search & tier filter on packages.html
  var searchInput = document.querySelector("[data-pkg-search]");
  var filterPills = Array.prototype.slice.call(document.querySelectorAll("[data-tier-filter]"));
  var pkgRows = Array.prototype.slice.call(document.querySelectorAll("[data-pkg-row]"));
  var countEl = document.querySelector("[data-pkg-count]");
  var emptyEl = document.querySelector("[data-pkg-empty]");

  if (pkgRows.length > 0) {
    var activeTier = "all";

    var applyFilter = function () {
      var q = searchInput ? searchInput.value.trim().toLowerCase() : "";
      var visible = 0;

      pkgRows.forEach(function (row) {
        var tier = row.getAttribute("data-tier") || "";
        var text = (row.getAttribute("data-search") || row.textContent).toLowerCase();
        var matchTier = activeTier === "all" || tier === activeTier;
        var matchQuery = !q || text.indexOf(q) !== -1;
        var show = matchTier && matchQuery;
        row.classList.toggle("is-hidden", !show);
        if (show) visible++;
      });

      if (countEl) {
        countEl.textContent = "Showing " + visible + " of " + pkgRows.length + " packages";
      }
      if (emptyEl) {
        emptyEl.classList.toggle("is-hidden", visible > 0);
      }
    };

    if (searchInput) {
      searchInput.addEventListener("input", applyFilter);
    }

    filterPills.forEach(function (pill) {
      pill.addEventListener("click", function () {
        activeTier = pill.getAttribute("data-tier-filter") || "all";
        filterPills.forEach(function (p) {
          p.classList.toggle("is-active", p === pill);
          p.setAttribute("aria-pressed", String(p === pill));
        });
        applyFilter();
      });
    });

    applyFilter();
  }

  // 5. Optional tab switchers (e.g. code examples)
  document.querySelectorAll("[data-tabs]").forEach(function (container) {
    var buttons = Array.prototype.slice.call(container.querySelectorAll("[role='tab']"));
    var panels = Array.prototype.slice.call(container.querySelectorAll("[role='tabpanel']"));

    buttons.forEach(function (btn) {
      btn.addEventListener("click", function () {
        var targetId = btn.getAttribute("aria-controls");
        buttons.forEach(function (b) {
          b.setAttribute("aria-selected", String(b === btn));
        });
        panels.forEach(function (p) {
          p.classList.toggle("is-hidden", p.id !== targetId);
        });
      });
    });
  });
})();
