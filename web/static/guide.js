// Goal picker shared by the Jobs and Schedules forms. Goals and plans come from the API.
(function () {
  const { api, el, scanOptionsFromForm } = KitelonUI;

  function field(labelText, input) {
    const label = el("label", null, labelText);
    label.appendChild(input);
    return label;
  }

  function option(value, text) {
    const o = el("option", null, text);
    o.value = value;
    return o;
  }

  function renderPlan(box, plan) {
    box.innerHTML = "";
    box.appendChild(el("h3", null, "This will scan " + plan.target));
    box.appendChild(el("p", null, plan.intensity_label));
    const list = el("ul");
    plan.tools.forEach((t) => {
      const li = el("li");
      li.appendChild(el("strong", null, t.label));
      li.appendChild(document.createTextNode(": " + t.finds));
      list.appendChild(li);
    });
    box.appendChild(list);
    plan.notes.forEach((n) => box.appendChild(el("p", "field-hint", n)));
    box.appendChild(el("code", null, plan.command));
    box.hidden = false;
  }

  // "400 {"detail": "..."}" from api() -> the sentence itself.
  function errorText(err) {
    try {
      return JSON.parse(err.message.replace(/^\d+ /, "")).detail || err.message;
    } catch (_e) {
      return err.message;
    }
  }

  // First submit shows the plan, the second one goes ahead. Any edit starts over.
  function bind({ form, container, advanced, goals, confirmLabel }) {
    const button = form.querySelector('button[type="submit"]');
    const target = form.querySelector('[name="target"]');
    const buttonLabel = button.textContent;
    const targetExample = target.placeholder;
    let plan = null;

    const goal = el("select");
    goals.forEach((g) => goal.appendChild(option(g.id, g.title)));
    goal.appendChild(option("", "Choose the scan mode myself (advanced)"));
    const about = el("span", "field-hint");
    const goalField = field("What do you want to find out?", goal);
    goalField.appendChild(about);

    const level = el("select");
    const levelField = field("How far should it go?", level);
    const port = el("input");
    port.type = "number";
    port.min = "1";
    port.max = "65535";
    port.placeholder = "Default web ports";
    const portField = field("Port (optional)", port);
    const box = el("div", "plan-box");
    box.setAttribute("aria-live", "polite");
    container.append(goalField, levelField, portField);
    button.before(box);

    const current = () => goals.find((g) => g.id === goal.value);

    function reset() {
      plan = null;
      box.hidden = true;
      button.textContent = current() ? "Review scan" : buttonLabel;
    }

    function showLevel() {
      const chosen = current() && current().levels.find((l) => l.id === level.value);
      portField.hidden = !(chosen && chosen.port);
      if (portField.hidden) port.value = "";
    }

    function showGoal() {
      const g = current();
      advanced.hidden = !!g;
      about.textContent = g ? g.about : "";
      target.placeholder = g ? g.example : targetExample;
      level.innerHTML = "";
      (g ? g.levels : []).forEach((l) => level.appendChild(option(l.id, l.label + " (" + l.intensity + ")")));
      if (g) level.value = g.default_level;
      levelField.hidden = !g || g.levels.length < 2;
      showLevel();
    }

    goal.addEventListener("change", showGoal);
    level.addEventListener("change", showLevel);
    form.addEventListener("input", reset);
    form.addEventListener("reset", () => setTimeout(() => { showGoal(); reset(); }));
    showGoal();
    reset();

    // Resolves to {target, mode, options}, or null while the plan is waiting for a yes.
    async function prepare(workspace) {
      if (!current()) {
        const fd = new FormData(form);
        return { target: fd.get("target"), mode: fd.get("mode"), options: scanOptionsFromForm(form) };
      }
      if (plan) {
        const ready = plan;
        reset();
        return { target: ready.target, mode: ready.mode, options: ready.options };
      }
      const asked = [goal.value, target.value, level.value, port.value].join("\n");
      let result;
      try {
        result = await api("/api/v1/scan-plan", {
          method: "POST",
          body: JSON.stringify({
            goal: goal.value,
            target: target.value,
            level: level.value,
            port: port.value,
            workspace,
          }),
        });
      } catch (err) {
        box.innerHTML = "";
        box.appendChild(el("p", "error", errorText(err)));
        box.hidden = false;
        return null;
      }
      // Edited while the plan was loading: what came back no longer matches the form.
      if (asked !== [goal.value, target.value, level.value, port.value].join("\n")) return null;
      plan = result;
      renderPlan(box, plan);
      button.textContent = confirmLabel;
      return null;
    }

    return { prepare };
  }

  window.KitelonGuide = { bind };
})();
