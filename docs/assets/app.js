(() => {
  const root = document.documentElement;
  const toggle = document.querySelector("[data-theme-toggle]");
  const themeMeta = document.querySelector('meta[name="theme-color"]');

  const systemDark = () =>
    window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;

  const currentTheme = () => {
    if (root.dataset.theme === "light" || root.dataset.theme === "dark") {
      return root.dataset.theme;
    }
    return systemDark() ? "dark" : "light";
  };

  const syncThemeMeta = () => {
    if (themeMeta) {
      themeMeta.setAttribute("content", currentTheme() === "dark" ? "#080e18" : "#f5f7fb");
    }
  };

  const setTheme = (theme, persist = true) => {
    root.dataset.theme = theme;
    if (persist) {
      try {
        localStorage.setItem("pwrot-theme", theme);
      } catch (_) {}
    }
    if (toggle) {
      toggle.setAttribute("aria-label", `Switch to ${theme === "dark" ? "light" : "dark"} theme`);
      toggle.title = `Switch to ${theme === "dark" ? "light" : "dark"} theme`;
    }
    syncThemeMeta();
  };

  if (toggle) {
    setTheme(currentTheme(), false);
    toggle.addEventListener("click", () => {
      setTheme(currentTheme() === "dark" ? "light" : "dark");
    });
  } else {
    syncThemeMeta();
  }

  document.querySelectorAll("[data-copy]").forEach((button) => {
    button.addEventListener("click", async () => {
      const block = button.closest(".code-block");
      const code = block ? block.querySelector("pre code") : null;
      if (!code) return;

      const text = code.textContent || "";
      const original = button.textContent;
      try {
        await navigator.clipboard.writeText(text);
        button.textContent = "Copied";
      } catch (_) {
        const area = document.createElement("textarea");
        area.value = text;
        area.setAttribute("readonly", "");
        area.style.position = "fixed";
        area.style.opacity = "0";
        document.body.appendChild(area);
        area.select();
        document.execCommand("copy");
        area.remove();
        button.textContent = "Copied";
      }
      window.setTimeout(() => {
        button.textContent = original || "Copy";
      }, 1500);
    });
  });

  document.querySelectorAll("[data-year]").forEach((node) => {
    node.textContent = String(new Date().getFullYear());
  });
})();
