(function () {
  // Indicator-க்கான நடை (CSS)
  var css =
    '.hint{display:none;font-size:13px;font-weight:bold;margin:-8px 0 12px}' +
    '.hint.show{display:block}' +
    '.hint.ok{color:#16a34a}.hint.bad{color:#dc2626}' +
    'input.ok,textarea.ok{border-color:#16a34a !important}' +
    'input.bad,textarea.bad{border-color:#dc2626 !important}';
  var st = document.createElement('style');
  st.textContent = css;
  document.head.appendChild(st);

  // சரிபார்க்கும் விதிகள்
  var rules = {
    name:     { test: function (v) { return v.length >= 2; }, msg: 'பெயர் குறைந்தது 2 எழுத்து இருக்க வேண்டும்' },
    phone:    { test: function (v) { return /^[0-9]{10}$/.test(v); }, msg: 'Phone எண் சரியாக 10 இலக்கங்கள் இருக்க வேண்டும்' },
    email:    { test: function (v) { return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v); }, msg: 'சரியான email எழுதுங்கள் (உதாரணம்: name@gmail.com)' },
    password: { test: function (v) { return v.length >= 6; }, msg: 'Password குறைந்தது 6 எழுத்து இருக்க வேண்டும்' },
    message:  { test: function (v) { return v.length >= 3; }, msg: 'உங்கள் செய்தியை எழுதுங்கள்' }
  };

  function check(el) {
    var v = el.value.trim();
    var rule = rules[el.dataset.rule];
    var ok, msg;

    if (rule) {
      ok = rule.test(v);
      msg = rule.msg;
    } else if (el.hasAttribute('required')) {
      ok = v.length > 0;
      msg = 'இதை நிரப்புங்கள்';
    } else {
      return true;
    }

    el.classList.toggle('ok', ok);
    el.classList.toggle('bad', !ok);
    el._hint.className = 'hint show ' + (ok ? 'ok' : 'bad');
    el._hint.textContent = ok ? '✓ சரி' : '✕ ' + msg;
    return ok;
  }

  document.querySelectorAll('form').forEach(function (form) {
    form.setAttribute('novalidate', '');
    var fields = Array.prototype.slice.call(
      form.querySelectorAll('input:not([type=hidden]), textarea')
    );

    fields.forEach(function (el) {
      var hint = document.createElement('small');
      hint.className = 'hint';
      el.insertAdjacentElement('afterend', hint);
      el._hint = hint;

      el.addEventListener('input', function () {
        // Phone-ல் இலக்கங்கள் மட்டும், அதிகபட்சம் 10
        if (el.dataset.rule === 'phone') {
          el.value = el.value.replace(/\D/g, '').slice(0, 10);
        }
        if (el._touched) check(el);
      });
      el.addEventListener('blur', function () {
        el._touched = true;
        check(el);
      });
    });

    form.addEventListener('submit', function (e) {
      var firstBad = null;
      fields.forEach(function (el) {
        el._touched = true;
        if (!check(el) && !firstBad) firstBad = el;
      });
      if (firstBad) {
        e.preventDefault();
        firstBad.focus();
      }
    });
  });
})();