// webv site: mobile menu, copy buttons, active nav link, check filter. No dependencies.
(function () {
  var btn = document.querySelector(".menu-btn");
  var nav = document.querySelector(".nav");
  if (btn && nav) {
    btn.addEventListener("click", function () {
      var open = nav.classList.toggle("open");
      btn.setAttribute("aria-expanded", open ? "true" : "false");
    });
  }

  var here = location.pathname.split("/").pop() || "index.html";
  document.querySelectorAll(".nav a").forEach(function (a) {
    if (a.getAttribute("href") === here) a.classList.add("active");
  });

  document.querySelectorAll("pre").forEach(function (pre) {
    if (pre.closest(".term")) return;
    var b = document.createElement("button");
    b.className = "copy";
    b.type = "button";
    b.textContent = "Copy";
    b.addEventListener("click", function () {
      var code = pre.querySelector("code") || pre;
      // Leave out prompts ("$ ") and comments-only lines are kept as-is.
      var text = Array.prototype.map.call(code.childNodes, function (n) {
        return n.classList && n.classList.contains("p") ? "" : n.textContent;
      }).join("");
      navigator.clipboard.writeText(text.trim()).then(function () {
        b.textContent = "Copied";
        b.classList.add("done");
        setTimeout(function () { b.textContent = "Copy"; b.classList.remove("done"); }, 1500);
      });
    });
    pre.appendChild(b);
  });

  // Checks page: text search + kind filter.
  var search = document.getElementById("check-search");
  if (search) {
    var kind = "all";
    var checks = document.querySelectorAll(".check");
    var groups = document.querySelectorAll("[data-group]");
    var apply = function () {
      var q = search.value.trim().toLowerCase();
      checks.forEach(function (c) {
        var okKind = kind === "all" || c.dataset.kind === kind;
        var okText = !q || c.textContent.toLowerCase().indexOf(q) !== -1;
        c.classList.toggle("hidden", !(okKind && okText));
      });
      groups.forEach(function (g) {
        g.classList.toggle("hidden", !g.querySelector(".check:not(.hidden)"));
      });
    };
    search.addEventListener("input", apply);
    document.querySelectorAll(".filter button").forEach(function (b) {
      b.addEventListener("click", function () {
        document.querySelectorAll(".filter button").forEach(function (x) { x.classList.remove("on"); });
        b.classList.add("on");
        kind = b.dataset.kind;
        apply();
      });
    });
  }
})();
