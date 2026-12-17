// Small enhancements; every page also works without JavaScript.
(function () {
  document.querySelectorAll("form[data-confirm]").forEach(function (form) {
    form.addEventListener("submit", function (e) {
      if (!window.confirm(form.getAttribute("data-confirm"))) e.preventDefault();
    });
  });

  document.querySelectorAll("form.rules-form").forEach(function (form) {
    var childDefaults = (form.getAttribute("data-child-defaults") || "").split(",").filter(Boolean);
    var boxes = Array.prototype.slice.call(form.querySelectorAll('input[name="services"][type="checkbox"]'));

    function updateCounts() {
      form.querySelectorAll("details.svc-group").forEach(function (group) {
        var n = group.querySelectorAll('input[type="checkbox"]:checked').length;
        var badge = group.querySelector("[data-count]");
        if (badge) badge.textContent = n ? String(n) : "";
      });
    }

    function applyLevel(level, userChanged) {
      var adult = level === "adult";
      form.querySelectorAll(".protected-only").forEach(function (el) { el.hidden = adult; });
      boxes.forEach(function (box) {
        if (!box.hasAttribute("data-locked")) return;
        if (adult) {
          if (box.disabled) { box.disabled = false; box.checked = false; }
        } else {
          box.checked = true;
          box.disabled = true;
        }
      });
      if (userChanged && level === "child") {
        var anyChosen = boxes.some(function (b) { return b.checked && !b.hasAttribute("data-locked"); });
        if (!anyChosen) {
          boxes.forEach(function (b) {
            if (childDefaults.indexOf(b.value) !== -1) {
              b.checked = true;
              var group = b.closest("details");
              if (group) group.open = true;
            }
          });
        }
      }
      updateCounts();
    }

    form.querySelectorAll('input[name="level"]').forEach(function (radio) {
      radio.addEventListener("change", function () { if (radio.checked) applyLevel(radio.value, true); });
    });
    boxes.forEach(function (b) { b.addEventListener("change", updateCounts); });
    var current = form.querySelector('input[name="level"]:checked');
    applyLevel(current ? current.value : "teen", false);
  });
})();
