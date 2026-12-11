(() => {
  "use strict";
  const root = document.documentElement;
  const nav = document.getElementById("nav");
  const menuToggle = document.getElementById("menuToggle");
  const navLinks = document.getElementById("navLinks");
  const themeToggle = document.getElementById("themeToggle");

  // Theme: dark is the default; the toggle is optional and persisted locally.
  const stored = (() => {
    try { return localStorage.getItem("keylens-theme"); } catch (_) { return null; }
  })();
  if (stored === "light" || stored === "dark") root.dataset.theme = stored;
  themeToggle?.addEventListener("click", () => {
    const next = root.dataset.theme === "light" ? "dark" : "light";
    root.dataset.theme = next;
    try { localStorage.setItem("keylens-theme", next); } catch (_) {}
    themeToggle.setAttribute("aria-label", next === "light" ? "切换到深色主题" : "切换到浅色主题");
  });

  // Mobile navigation.
  menuToggle?.addEventListener("click", () => {
    const open = navLinks?.classList.toggle("is-open");
    menuToggle.setAttribute("aria-expanded", open ? "true" : "false");
  });
  navLinks?.querySelectorAll("a").forEach(a => a.addEventListener("click", () => {
    navLinks.classList.remove("is-open");
    menuToggle?.setAttribute("aria-expanded", "false");
  }));
  document.addEventListener("click", (event) => {
    if (!navLinks?.classList.contains("is-open")) return;
    if (navLinks.contains(event.target) || menuToggle?.contains(event.target)) return;
    navLinks.classList.remove("is-open");
    menuToggle?.setAttribute("aria-expanded", "false");
  });

  // Quiet sticky-nav state.
  const onScroll = () => nav?.classList.toggle("is-scrolled", window.scrollY > 10);
  onScroll();
  window.addEventListener("scroll", onScroll, { passive: true });

  // Scroll reveal — only section-level, not every element.
  const reveals = [...document.querySelectorAll(".reveal")];
  if ("IntersectionObserver" in window && reveals.length) {
    const io = new IntersectionObserver((entries) => {
      entries.forEach(entry => {
        if (entry.isIntersecting) {
          entry.target.classList.add("is-visible");
          io.unobserve(entry.target);
        }
      });
    }, { rootMargin: "0px 0px -8% 0px", threshold: 0.06 });
    reveals.forEach(el => io.observe(el));
  } else {
    reveals.forEach(el => el.classList.add("is-visible"));
  }

  // SHA copy: no external clipboard library.
  document.querySelectorAll("[data-copy]").forEach(button => {
    button.addEventListener("click", async () => {
      const value = button.dataset.copy || "";
      const old = button.textContent;
      try {
        if (navigator.clipboard?.writeText) {
          await navigator.clipboard.writeText(value);
        } else {
          const area = document.createElement("textarea");
          area.value = value;
          area.style.position = "fixed";
          area.style.opacity = "0";
          document.body.appendChild(area);
          area.select();
          document.execCommand("copy");
          area.remove();
        }
        button.textContent = "已复制";
        setTimeout(() => { button.textContent = old; }, 1600);
      } catch (_) {
        button.textContent = "请手动选择";
        setTimeout(() => { button.textContent = old; }, 1800);
      }
    });
  });

  // Native <details> is the accordion; no library, no layout thrash.
  const year = new Date().getFullYear();
  document.querySelectorAll("[data-year]").forEach(el => { el.textContent = String(year); });
})();
