/* garden docs: progressive enhancement (zero dependencies) */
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

  // 2. Active TOC scrollspy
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

  // 3. Tab switchers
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
