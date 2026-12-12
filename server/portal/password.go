package portal

import (
	"net/http"
	"strings"
	"unicode"
)

// Password rules shared by the portal and Central (user decision 2026-12-09:
// at least 8 characters).
const (
	MinPassword = 8
	MaxPassword = 128
)

// PasswordProblem explains, in plain words, why a new password is refused ("" = fine).
func PasswordProblem(pw, again, email string) string {
	n := len([]rune(pw))
	local, _, _ := strings.Cut(strings.ToLower(email), "@")
	switch {
	case n < MinPassword:
		return "Your password must be at least 8 characters long."
	case n > MaxPassword:
		return "Your password can be at most 128 characters long."
	case strings.TrimSpace(pw) == "":
		return "Your password cannot be only spaces."
	case local != "" && strings.EqualFold(pw, local) || strings.EqualFold(pw, email):
		return "Do not use your e-mail address as your password."
	case local != "" && len(local) >= 4 && strings.Contains(strings.ToLower(pw), local):
		return "Do not include your e-mail name in your password."
	case commonPassword(pw):
		return "That password is too easy to guess. Choose one that is not a common word or number pattern."
	case kinds(pw) < 2:
		return "Mix at least two of: letters, numbers and symbols (for example a word with a number)."
	case pw != again:
		return "The two passwords do not match. Type the same password in both boxes."
	}
	return ""
}

// kinds counts letters, digits and other characters used (0-3).
func kinds(pw string) int {
	var l, d, o int
	for _, r := range pw {
		switch {
		case unicode.IsLetter(r):
			l = 1
		case unicode.IsDigit(r):
			d = 1
		default:
			o = 1
		}
	}
	return l + d + o
}

// ponytail: short list of the passwords tried first by attackers; a breach-list lookup would need a network call
var common = map[string]bool{"password": true, "password1": true, "password12": true, "password123": true, "password@123": true, "passw0rd": true, "p@ssw0rd": true, "p@ssword": true,
	"12345678": true, "123456789": true, "1234567890": true, "qwerty123": true, "qwertyuiop": true, "admin123": true, "admin@123": true, "welcome1": true, "welcome123": true, "welcome@123": true,
	"india123": true, "india@123": true, "enforix1": true, "enforix123": true, "enforix@123": true, "ametecs123": true, "ametecs@123": true, "iloveyou1": true, "abc12345": true, "abcd1234": true, "test1234": true, "test@123": true}

func commonPassword(pw string) bool { return common[strings.ToLower(pw)] }

// PasswordJS adds a show/hide eye button to every password box and live
// hints (minimum length, matching repeat box), the price calculator, copy
// buttons and the "Nothing here yet" row of empty tables. Served from /static/pw.js so
// the strict CSP only needs script-src 'self'.
const PasswordJS = `(function(){
var eye='<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M1 12s4-7 11-7 11 7 11 7-4 7-11 7S1 12 1 12z"/><circle cx="12" cy="12" r="3"/></svg>';
var off='<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M17.9 17.9A10.1 10.1 0 0 1 12 19C5 19 1 12 1 12a18.5 18.5 0 0 1 5.1-5.9M9.9 4.2A9.1 9.1 0 0 1 12 4c7 0 11 7 11 7a18.5 18.5 0 0 1-2.2 3.2M1 1l22 22"/></svg>';
document.querySelectorAll('input[type=password]').forEach(function(i){
 var w=document.createElement('span');w.className='pw';i.parentNode.insertBefore(w,i);w.appendChild(i);
 var b=document.createElement('button');b.type='button';b.className='eye';b.innerHTML=eye;b.setAttribute('aria-label','Show password');b.title='Show password';w.appendChild(b);
 b.addEventListener('click',function(){var show=i.type==='password';i.type=show?'text':'password';b.innerHTML=show?off:eye;var t=show?'Hide password':'Show password';b.setAttribute('aria-label',t);b.title=t;i.focus();});
 var h=document.createElement('small');h.className='pwhint';h.setAttribute('aria-live','polite');w.parentNode.insertBefore(h,w.nextSibling);
 var min=parseInt(i.getAttribute('minlength')||'0',10),first=null;
 if(/2$/.test(i.name)){var n=i.name.slice(0,-1);first=i.form&&i.form.querySelector('input[name='+n+'],input[name='+n+'1]');}
 function check(){var v=i.value,m='';
  if(min&&v.length&&v.length<min)m='At least '+min+' characters ('+v.length+' so far).';
  else if(first&&v.length&&v!==first.value)m='The passwords do not match yet.';
  h.textContent=m;i.setCustomValidity(m);}
 i.addEventListener('input',check);if(first)first.addEventListener('input',check);
});
var q=document.getElementById('calc-qty');if(q){var f=function(v){return '\u20b9'+(v/100).toLocaleString('en-IN',{minimumFractionDigits:2,maximumFractionDigits:2});},c=function(){
 var n=Math.max(1,Math.floor(+q.value||1)),u=+q.getAttribute('data-unit'),s=n*u,g=Math.round(s*(+q.getAttribute('data-gst'))/10000);
 document.getElementById('calc-sub').textContent=f(s);document.getElementById('calc-gst').textContent=f(g);document.getElementById('calc-tot').textContent=f(s+g);};q.addEventListener('input',c);c();}
document.querySelectorAll('main table').forEach(function(t){if(t.querySelector('td'))return;var n=t.querySelectorAll('th').length;if(!n)return;
 var c=t.insertRow(-1).insertCell(0);c.colSpan=n;c.className='empty';c.innerHTML='<b>Nothing here yet</b>Entries appear here as soon as there are any.';});
document.querySelectorAll('form[data-confirm]').forEach(function(f){f.addEventListener('submit',function(ev){if(!confirm(f.getAttribute('data-confirm')))ev.preventDefault();});});
document.querySelectorAll('details.menu').forEach(function(d){d.addEventListener('toggle',function(){if(d.open)document.querySelectorAll('details.menu[open]').forEach(function(o){if(o!==d)o.open=false;});});});
document.addEventListener('click',function(ev){document.querySelectorAll('details.menu[open]').forEach(function(o){if(!o.contains(ev.target))o.open=false;});});
document.querySelectorAll('button[data-copy]').forEach(function(b){b.addEventListener('click',function(){
 var t=b.getAttribute('data-copy'),l=b.textContent;
 (navigator.clipboard?navigator.clipboard.writeText(t):Promise.reject()).then(function(){b.textContent='Copied';},function(){b.textContent='Select and copy';}).then(function(){setTimeout(function(){b.textContent=l;},1500);});
});});
})();`

// ServePasswordJS serves PasswordJS.
func ServePasswordJS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Write([]byte(PasswordJS))
}

const pwScript = `<script src="/static/pw.js" defer></script>`
