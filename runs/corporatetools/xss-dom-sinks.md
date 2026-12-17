# DOM sink analysis — all pulled JS bundles

files scanned: 41

## sink frequency

| sink | hits |
|---|---|
| window.name | 1895 |
| innerHTML | 95 |
| location-assign | 95 |
| eval | 65 |
| iframe-src | 40 |
| document.cookie | 33 |
| msg-listener | 29 |
| atob | 25 |
| open-redirect | 19 |
| script-inject | 17 |
| html-untrusted | 12 |
| postMessage-wild | 9 |
| new Function | 9 |
| ng-bind-html | 7 |
| outerHTML | 4 |
| srcdoc | 3 |
| jQuery-html | 3 |
| document.referrer | 2 |
| insertAdjacentHTML | 1 |

## hits by file (deduped, first 3 per file+sink)

### auth-snapshots/ct_theme_bundle.js — document.cookie (2 hits)
- L8: ``),se.disableMutationObserver=!0),document.querySelector("body").setAttribute("data-aos-easing",se.easing),document.querySelector("body").setAttribute("data-aos-duration",se.duration),document.querySe`
- L8: ``),se.disableMutationObserver=!0),document.querySelector("body").setAttribute("data-aos-easing",se.easing),document.querySelector("body").setAttribute("data-aos-duration",se.duration),document.querySe`

### auth-snapshots/ct_theme_bundle.js — iframe-src (3 hits)
- L8: ``),se.disableMutationObserver=!0),document.querySelector("body").setAttribute("data-aos-easing",se.easing),document.querySelector("body").setAttribute("data-aos-duration",se.duration),document.querySe`
- L8: ``),se.disableMutationObserver=!0),document.querySelector("body").setAttribute("data-aos-easing",se.easing),document.querySelector("body").setAttribute("data-aos-duration",se.duration),document.querySe`
- L8: ``),se.disableMutationObserver=!0),document.querySelector("body").setAttribute("data-aos-easing",se.easing),document.querySelector("body").setAttribute("data-aos-duration",se.duration),document.querySe`

### auth-snapshots/ct_theme_bundle.js — innerHTML (6 hits)
- L1: `function Gn(b){return b&&b.__esModule&&Object.prototype.hasOwnProperty.call(b,"default")?b.default:b}var Bt={exports:{}};var Xi=Bt.exports,Xn;function Yi(){return Xn||(Xn=1,(function(b){(function(C,L)`
- L1: `function Gn(b){return b&&b.__esModule&&Object.prototype.hasOwnProperty.call(b,"default")?b.default:b}var Bt={exports:{}};var Xi=Bt.exports,Xn;function Yi(){return Xn||(Xn=1,(function(b){(function(C,L)`
- L1: `function Gn(b){return b&&b.__esModule&&Object.prototype.hasOwnProperty.call(b,"default")?b.default:b}var Bt={exports:{}};var Xi=Bt.exports,Xn;function Yi(){return Xn||(Xn=1,(function(b){(function(C,L)`

### auth-snapshots/ct_theme_bundle.js — script-inject (1 hits)
- L1: `function Gn(b){return b&&b.__esModule&&Object.prototype.hasOwnProperty.call(b,"default")?b.default:b}var Bt={exports:{}};var Xi=Bt.exports,Xn;function Yi(){return Xn||(Xn=1,(function(b){(function(C,L)`

### auth-snapshots/ct_theme_bundle.js — window.name (1 hits)
- L1: `function Gn(b){return b&&b.__esModule&&Object.prototype.hasOwnProperty.call(b,"default")?b.default:b}var Bt={exports:{}};var Xi=Bt.exports,Xn;function Yi(){return Xn||(Xn=1,(function(b){(function(C,L)`

### auth-snapshots/entry.js — location-assign (2 hits)
- L80: `window.location.replace(entry.redirectUri)`
- L111: `window.location.replace(entry.destination)`

### auth-snapshots/nw_theme_bundle.js — iframe-src (2 hits)
- L2: `!function(){var e,n,t,r={428:function(e){"use strict";e.exports=window.jQuery},478:function(e,n,t){var r={"./accordion":[8077,3131],"./accordion.js":[8077,3131],"./back-to-top":[5586,2462],"./back-to-`
- L2: `!function(){var e,n,t,r={428:function(e){"use strict";e.exports=window.jQuery},478:function(e,n,t){var r={"./accordion":[8077,3131],"./accordion.js":[8077,3131],"./back-to-top":[5586,2462],"./back-to-`

### auth-snapshots/nw_theme_bundle.js — script-inject (2 hits)
- L2: `!function(){var e,n,t,r={428:function(e){"use strict";e.exports=window.jQuery},478:function(e,n,t){var r={"./accordion":[8077,3131],"./accordion.js":[8077,3131],"./back-to-top":[5586,2462],"./back-to-`
- L2: `!function(){var e,n,t,r={428:function(e){"use strict";e.exports=window.jQuery},478:function(e,n,t){var r={"./accordion":[8077,3131],"./accordion.js":[8077,3131],"./back-to-top":[5586,2462],"./back-to-`

### auth-snapshots/nw_theme_bundle.js — window.name (1 hits)
- L2: `!function(){var e,n,t,r={428:function(e){"use strict";e.exports=window.jQuery},478:function(e,n,t){var r={"./accordion":[8077,3131],"./accordion.js":[8077,3131],"./back-to-top":[5586,2462],"./back-to-`

### auth-snapshots/portal-common.js — atob (2 hits)
- L1: `webpackJsonp([0],Array(86).concat([function(e,t,n){"use strict";var c=n(717);e.exports=function(){var e=function(e,t){return e.slice(Math.max(e.length-t,0))},t=function(e){return 0===e.length};this.is`
- L1: `webpackJsonp([0],Array(86).concat([function(e,t,n){"use strict";var c=n(717);e.exports=function(){var e=function(e,t){return e.slice(Math.max(e.length-t,0))},t=function(e){return 0===e.length};this.is`

### auth-snapshots/portal-common.js — document.referrer (1 hits)
- L1: `webpackJsonp([0],Array(86).concat([function(e,t,n){"use strict";var c=n(717);e.exports=function(){var e=function(e,t){return e.slice(Math.max(e.length-t,0))},t=function(e){return 0===e.length};this.is`

### auth-snapshots/portal-common.js — iframe-src (1 hits)
- L1: `webpackJsonp([0],Array(86).concat([function(e,t,n){"use strict";var c=n(717);e.exports=function(){var e=function(e,t){return e.slice(Math.max(e.length-t,0))},t=function(e){return 0===e.length};this.is`

### auth-snapshots/portal-common.js — innerHTML (1 hits)
- L1: `webpackJsonp([0],Array(86).concat([function(e,t,n){"use strict";var c=n(717);e.exports=function(){var e=function(e,t){return e.slice(Math.max(e.length-t,0))},t=function(e){return 0===e.length};this.is`

### auth-snapshots/portal-common.js — location-assign (4 hits)
- L1: `webpackJsonp([0],Array(86).concat([function(e,t,n){"use strict";var c=n(717);e.exports=function(){var e=function(e,t){return e.slice(Math.max(e.length-t,0))},t=function(e){return 0===e.length};this.is`
- L1: `webpackJsonp([0],Array(86).concat([function(e,t,n){"use strict";var c=n(717);e.exports=function(){var e=function(e,t){return e.slice(Math.max(e.length-t,0))},t=function(e){return 0===e.length};this.is`
- L1: `webpackJsonp([0],Array(86).concat([function(e,t,n){"use strict";var c=n(717);e.exports=function(){var e=function(e,t){return e.slice(Math.max(e.length-t,0))},t=function(e){return 0===e.length};this.is`

### auth-snapshots/portal-common.js — script-inject (1 hits)
- L1: `webpackJsonp([0],Array(86).concat([function(e,t,n){"use strict";var c=n(717);e.exports=function(){var e=function(e,t){return e.slice(Math.max(e.length-t,0))},t=function(e){return 0===e.length};this.is`

### auth-snapshots/portal-common.js — window.name (12 hits)
- L1: `webpackJsonp([0],Array(86).concat([function(e,t,n){"use strict";var c=n(717);e.exports=function(){var e=function(e,t){return e.slice(Math.max(e.length-t,0))},t=function(e){return 0===e.length};this.is`
- L1: `webpackJsonp([0],Array(86).concat([function(e,t,n){"use strict";var c=n(717);e.exports=function(){var e=function(e,t){return e.slice(Math.max(e.length-t,0))},t=function(e){return 0===e.length};this.is`
- L1: `webpackJsonp([0],Array(86).concat([function(e,t,n){"use strict";var c=n(717);e.exports=function(){var e=function(e,t){return e.slice(Math.max(e.length-t,0))},t=function(e){return 0===e.length};this.is`

### builder-agent-Bl9t27V-.js — window.name (10 hits)
- L1: `import{n as e}from"./rolldown-runtime-BUHUb4IH.js";import{r as t}from"./toolbar-shell-CAuzMKnn.js";import{n}from"./createLucideIcon-CDiwG8da.js";import{t as r}from"./skeleton-B5sZodGN.js";import{n as `
- L1: `import{n as e}from"./rolldown-runtime-BUHUb4IH.js";import{r as t}from"./toolbar-shell-CAuzMKnn.js";import{n}from"./createLucideIcon-CDiwG8da.js";import{t as r}from"./skeleton-B5sZodGN.js";import{n as `
- L1: `import{n as e}from"./rolldown-runtime-BUHUb4IH.js";import{r as t}from"./toolbar-shell-CAuzMKnn.js";import{n}from"./createLucideIcon-CDiwG8da.js";import{t as r}from"./skeleton-B5sZodGN.js";import{n as `

### builder-auth-cSqo45xE.js — atob (3 hits)
- L9: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),this.#o.enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),document.`
- L9: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),this.#o.enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),document.`
- L9: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),this.#o.enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),document.`

### builder-auth-cSqo45xE.js — document.cookie (2 hits)
- L9: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),this.#o.enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),document.`
- L9: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),this.#o.enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),document.`

### builder-auth-cSqo45xE.js — location-assign (8 hits)
- L4: `For more information see: https://developer.mozilla.org/en-US/docs/Web/Security/Secure_Contexts`),this.#c=e,deprecatedBoundMethods(this,`KC-DEP-003`,[`init`,`login`,`createLoginUrl`,`logout`,`createLo`
- L4: `For more information see: https://developer.mozilla.org/en-US/docs/Web/Security/Secure_Contexts`),this.#c=e,deprecatedBoundMethods(this,`KC-DEP-003`,[`init`,`login`,`createLoginUrl`,`logout`,`createLo`
- L4: `For more information see: https://developer.mozilla.org/en-US/docs/Web/Security/Secure_Contexts`),this.#c=e,deprecatedBoundMethods(this,`KC-DEP-003`,[`init`,`login`,`createLoginUrl`,`logout`,`createLo`

### builder-auth-cSqo45xE.js — open-redirect (1 hits)
- L4: `For more information see: https://developer.mozilla.org/en-US/docs/Web/Security/Secure_Contexts`),this.#c=e,deprecatedBoundMethods(this,`KC-DEP-003`,[`init`,`login`,`createLoginUrl`,`logout`,`createLo`

### builder-index.js — location-assign (3 hits)
- L17: ``.trim();window.open(`mailto:it-apps@corporatetools.com?subject=${encodeURIComponent(t)}&body=${encodeURIComponent(n)}`)};return(0,q.jsx)(`div`,{className:`flex min-h-screen flex-col items-center just`
- L17: ``.trim();window.open(`mailto:it-apps@corporatetools.com?subject=${encodeURIComponent(t)}&body=${encodeURIComponent(n)}`)};return(0,q.jsx)(`div`,{className:`flex min-h-screen flex-col items-center just`
- L17: ``.trim();window.open(`mailto:it-apps@corporatetools.com?subject=${encodeURIComponent(t)}&body=${encodeURIComponent(n)}`)};return(0,q.jsx)(`div`,{className:`flex min-h-screen flex-col items-center just`

### builder-index.js — open-redirect (1 hits)
- L17: ``.trim();window.open(`mailto:it-apps@corporatetools.com?subject=${encodeURIComponent(t)}&body=${encodeURIComponent(n)}`)};return(0,q.jsx)(`div`,{className:`flex min-h-screen flex-col items-center just`

### builder-index.js — window.name (1 hits)
- L17: ``.trim();window.open(`mailto:it-apps@corporatetools.com?subject=${encodeURIComponent(t)}&body=${encodeURIComponent(n)}`)};return(0,q.jsx)(`div`,{className:`flex min-h-screen flex-col items-center just`

### chunk-GuestPay-De0X2zFQ.js — location-assign (1 hits)
- L1: `import{_ as L}from"./GlobalCheckout-ENOTx3a7.js";import{G as F}from"./GlobalInvoiceDetails-DRQFQ4CJ.js";import{_ as x,a as c,b as n,a4 as p,a3 as D,d as y,t as h,e as m,v as q,l as u,F as I,q as _,fi `

### chunk-callSurvey-B3e2emWH.js — window.name (2 hits)
- L1: `import{_ as C,o as f,a as m,b as w,a3 as E,e as b,u as i,eC as B,d as A,Q as g,ip as N,iq as $,i as y,h,ir as k,f as I,l as L,a8 as q,O,aa as R}from"./main-KviGptGd.js";import{E as T}from"./index-Di9P`
- L1: `import{_ as C,o as f,a as m,b as w,a3 as E,e as b,u as i,eC as B,d as A,Q as g,ip as N,iq as $,i as y,h,ir as k,f as I,l as L,a8 as q,O,aa as R}from"./main-KviGptGd.js";import{E as T}from"./index-Di9P`

### chunk-client-documents-helper.js — window.name (1 hits)
- L1: `(function(){try{var e=typeof window<"u"?window:typeof global<"u"?global:typeof globalThis<"u"?globalThis:typeof self<"u"?self:{};e.SENTRY_RELEASE={id:"600eac404ebc2b28a65766ec284cb7a385ba81f6"};var n=`

### ct-frontend-bundle-2.57.23.js — atob (4 hits)
- L10: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),g(this,p).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),documen`
- L10: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),g(this,p).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),documen`
- L10: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),g(this,p).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),documen`

### ct-frontend-bundle-2.57.23.js — document.cookie (5 hits)
- L10: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),g(this,p).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),documen`
- L10: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),g(this,p).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),documen`
- L10: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),g(this,p).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),documen`

### ct-frontend-bundle-2.57.23.js — location-assign (12 hits)
- L5: `For more information see: https://developer.mozilla.org/en-US/docs/Web/Security/Secure_Contexts`),N(this,_,e)}async init(e={}){var n;if(this.didInitialize)throw new Error("A 'Keycloak' instance can on`
- L5: `For more information see: https://developer.mozilla.org/en-US/docs/Web/Security/Secure_Contexts`),N(this,_,e)}async init(e={}){var n;if(this.didInitialize)throw new Error("A 'Keycloak' instance can on`
- L5: `For more information see: https://developer.mozilla.org/en-US/docs/Web/Security/Secure_Contexts`),N(this,_,e)}async init(e={}){var n;if(this.didInitialize)throw new Error("A 'Keycloak' instance can on`

### ct-frontend-bundle-2.57.23.js — msg-listener (3 hits)
- L10: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),g(this,p).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),documen`
- L10: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),g(this,p).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),documen`
- L10: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),g(this,p).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),documen`

### ct-frontend-bundle-2.57.23.js — open-redirect (1 hits)
- L5: `For more information see: https://developer.mozilla.org/en-US/docs/Web/Security/Secure_Contexts`),N(this,_,e)}async init(e={}){var n;if(this.didInitialize)throw new Error("A 'Keycloak' instance can on`

### ct-frontend-main-2.57.23.js — atob (2 hits)
- L6375: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),It(this,cr).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),docum`
- L6375: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),It(this,cr).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),docum`

### ct-frontend-main-2.57.23.js — document.cookie (4 hits)
- L6375: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),It(this,cr).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),docum`
- L6375: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),It(this,cr).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),docum`
- L7250: `Caused by: `,jL=Symbol("causeStack");function n2t(e,t){const n=be.hasOwnProp(e,jL)&&e[jL];return n&&t.endsWith(n)?t.length-n.length:-1}function r2t(e,t){try{const n=t&&t.stack;if(typeof n!="string"||!`

### ct-frontend-main-2.57.23.js — iframe-src (4 hits)
- L7283: `(found in ${Jv(e)})`},oDt=(e,t)=>{const{errorHandler:n}=e.config;e.config.errorHandler=(r,o,i)=>{var u;const a=Jv(o,!1),s=o?rDt(o):"",l={componentName:a,lifecycleHook:i,trace:s};if((t==null?void 0:t.a`
- L7327: `${t.slice(-4)}`}function RU(e){if(!e||typeof e!="object")return null;const t=e[ns];return t&&typeof t=="object"&&(t.file||t.first_name||t.last_name)?t:e.file||e.first_name||e.last_name?e:null}function`
- L7327: `${t.slice(-4)}`}function RU(e){if(!e||typeof e!="object")return null;const t=e[ns];return t&&typeof t=="object"&&(t.file||t.first_name||t.last_name)?t:e.file||e.first_name||e.last_name?e:null}function`

### ct-frontend-main-2.57.23.js — innerHTML (17 hits)
- L14: `**/function K1(e,t,n,r){try{return r?e(...r):e()}catch(o){Y1(o,t,n)}}function fs(e,t,n,r){if(en(e)){const o=K1(e,t,n,r);return o&&bse(o)&&o.catch(i=>{Y1(i,t,n,void 0,!0)}),o}if(Ct(e)){const o=[];for(l`
- L18: `**/let K4;const OW=typeof window<"u"&&window.trustedTypes;if(OW)try{K4=OW.createPolicy("vue",{createHTML:e=>e})}catch{}const Ble=K4?e=>K4.createHTML(e):e=>e,TMe="http://www.w3.org/2000/svg",$Me="http:`
- L1971: ``)}this.styleElement.innerHTML=r}},hasBreakpoints:function(){return B5(this.template)==="object"},getAriaLabel:function(t){return this.$primevue.config.locale.aria?this.$primevue.config.locale.aria[t]`

### ct-frontend-main-2.57.23.js — location-assign (10 hits)
- L6370: `For more information see: https://developer.mozilla.org/en-US/docs/Web/Security/Secure_Contexts`),hf(this,bl,t)}};Xc=new WeakMap,ma=new WeakMap,Uv=new WeakMap,jv=new WeakMap,Hu=new WeakMap,zv=new Weak`
- L6370: `For more information see: https://developer.mozilla.org/en-US/docs/Web/Security/Secure_Contexts`),hf(this,bl,t)}};Xc=new WeakMap,ma=new WeakMap,Uv=new WeakMap,jv=new WeakMap,Hu=new WeakMap,zv=new Weak`
- L6370: `For more information see: https://developer.mozilla.org/en-US/docs/Web/Security/Secure_Contexts`),hf(this,bl,t)}};Xc=new WeakMap,ma=new WeakMap,Uv=new WeakMap,jv=new WeakMap,Hu=new WeakMap,zv=new Weak`

### ct-frontend-main-2.57.23.js — msg-listener (4 hits)
- L6375: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),It(this,cr).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),docum`
- L6375: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),It(this,cr).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),docum`
- L6375: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),It(this,cr).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),docum`

### ct-frontend-main-2.57.23.js — open-redirect (3 hits)
- L27: `*/var oF="store";function Ql(e){return e===void 0&&(e=null),fr(e!==null?e:oF)}function ZFe(e,t){return e.filter(t)[0]}function n5(e,t){if(t===void 0&&(t=[]),e===null||typeof e!="object")return e;var n`
- L6370: `For more information see: https://developer.mozilla.org/en-US/docs/Web/Security/Secure_Contexts`),hf(this,bl,t)}};Xc=new WeakMap,ma=new WeakMap,Uv=new WeakMap,jv=new WeakMap,Hu=new WeakMap,zv=new Weak`
- L7327: `${t.slice(-4)}`}function RU(e){if(!e||typeof e!="object")return null;const t=e[ns];return t&&typeof t=="object"&&(t.file||t.first_name||t.last_name)?t:e.file||e.first_name||e.last_name?e:null}function`

### ct-frontend-main-2.57.23.js — outerHTML (1 hits)
- L8763: ``);t.setAttribute(Qp,""),t.innerHTML=o}};function Hie(e){e()}function ZAe(e,t){const n=typeof t=="function"?t:nI;if(e.length===0)n();else{let r=Hie;Pt.mutateApproach===KSn&&(r=Fd.requestAnimationFrame`

### ct-frontend-main-2.57.23.js — postMessage-wild (1 hits)
- L7247: ``,Zkt={root:function(t){var n=t.props;return["p-image p-component",{"p-image-preview":n.preview}]},previewMask:"p-image-preview-mask",previewIcon:"p-image-preview-icon",mask:"p-image-mask p-overlay-ma`

### ct-frontend-main-2.57.23.js — script-inject (1 hits)
- L8766: `In order to be iterable, non-array objects must have a [Symbol.iterator]() method.`)}()}function fe(ie,ee){(ee==null||ee>ie.length)&&(ee=ie.length);for(var P=0,J=Array(ee);P<ee;P++)J[P]=ie[P];return J`

### ct-frontend-main-2.57.23.js — window.name (470 hits)
- L2: `var c6e=Object.defineProperty;var d6e=(e,t,n)=>t in e?c6e(e,t,{enumerable:!0,configurable:!0,writable:!0,value:n}):e[t]=n;var Ua=(e,t,n)=>d6e(e,typeof t!="symbol"?t+"":t,n);import{_ as Ae,a as N1,l as`
- L14: `**/function K1(e,t,n,r){try{return r?e(...r):e()}catch(o){Y1(o,t,n)}}function fs(e,t,n,r){if(en(e)){const o=K1(e,t,n,r);return o&&bse(o)&&o.catch(i=>{Y1(i,t,n,void 0,!0)}),o}if(Ct(e)){const o=[];for(l`
- L14: `**/function K1(e,t,n,r){try{return r?e(...r):e()}catch(o){Y1(o,t,n)}}function fs(e,t,n,r){if(en(e)){const o=K1(e,t,n,r);return o&&bse(o)&&o.catch(i=>{Y1(i,t,n,void 0,!0)}),o}if(Ct(e)){const o=[];for(l`

### guestpay.js — location-assign (1 hits)
- L1: `import{_ as L}from"./GlobalCheckout-CbY2WIP1.js";import{G as M}from"./GlobalInvoiceDetails-CKb56vds.js";import{_ as N,a as d,b as n,a4 as u,a3 as V,d as h,t as p,e as l,v as q,l as y,F,q as w,ff as W,`

### livechat-widget.es.js — atob (3 hits)
- L6653: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),Mt(this,Va).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),docum`
- L6653: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),Mt(this,Va).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),docum`
- L8155: `schedule();})();<\/script>`;function GS(e,t,a){const r=e.toLowerCase().lastIndexOf(t);return r===-1?null:`${e.slice(0,r)}${a}${e.slice(r)}`}function jKe(e){return _R(e,"mcp-app-chrome")==="none"}funct`

### livechat-widget.es.js — document.cookie (4 hits)
- L3: ``)}getSetCookie(){return this.get("set-cookie")||[]}get[Symbol.toStringTag](){return"AxiosHeaders"}static from(e){return e instanceof this?e:new this(e)}static concat(e,...t){const a=new this(e);retur`
- L3: ``)}getSetCookie(){return this.get("set-cookie")||[]}get[Symbol.toStringTag](){return"AxiosHeaders"}static from(e){return e instanceof this?e:new this(e)}static concat(e,...t){const a=new this(e);retur`
- L6653: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),Mt(this,Va).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),docum`

### livechat-widget.es.js — html-untrusted (3 hits)
- L5341: ``+l.text,this.inlineQueue.at(-1).src=d.text):a.push(l);continue}if(l=this.tokenizer.fences(t)){t=t.substring(l.raw.length),a.push(l);continue}if(l=this.tokenizer.heading(t)){t=t.substring(l.raw.length`
- L5368: ``}strong({tokens:e}){return`<strong>${this.parser.parseInline(e)}</strong>`}em({tokens:e}){return`<em>${this.parser.parseInline(e)}</em>`}codespan({text:e}){return`<code>${Kn(e,!0)}</code>`}br(e){retu`
- L5368: ``}strong({tokens:e}){return`<strong>${this.parser.parseInline(e)}</strong>`}em({tokens:e}){return`<em>${this.parser.parseInline(e)}</em>`}codespan({text:e}){return`<code>${Kn(e,!0)}</code>`}br(e){retu`

### livechat-widget.es.js — iframe-src (7 hits)
- L5334: ``,e=e.substring(E.length+1),h=$.slice(y)}}n.loose||(s?n.loose=!0:this.rules.other.doubleBlankLine.test(p)&&(s=!0)),n.items.push({type:"list_item",raw:p,task:!!this.options.gfm&&this.rules.other.listIs`
- L5341: ``+l.text,this.inlineQueue.at(-1).src=d.text):a.push(l);continue}if(l=this.tokenizer.fences(t)){t=t.substring(l.raw.length),a.push(l);continue}if(l=this.tokenizer.heading(t)){t=t.substring(l.raw.length`
- L5344: ``+l.raw,this.inlineQueue.at(-1).src=d.text):this.tokens.links[l.tag]||(this.tokens.links[l.tag]={href:l.href,title:l.title},a.push(l));continue}if(l=this.tokenizer.table(t)){t=t.substring(l.raw.length`

### livechat-widget.es.js — innerHTML (17 hits)
- L6: ``+i):a.stack=i}catch{}}throw a}}_request(e,t){typeof e=="string"?(t=t||{},t.url=e):t=e||{},t=ld(this.defaults,t);const{transitional:a,paramsSerializer:r,headers:i}=t;a!==void 0&&Fm.assertOptions(a,{si`
- L6: ``+i):a.stack=i}catch{}}throw a}}_request(e,t){typeof e=="string"?(t=t||{},t.url=e):t=e||{},t=ld(this.defaults,t);const{transitional:a,paramsSerializer:r,headers:i}=t;a!==void 0&&Fm.assertOptions(a,{si`
- L6: ``+i):a.stack=i}catch{}}throw a}}_request(e,t){typeof e=="string"?(t=t||{},t.url=e):t=e||{},t=ld(this.defaults,t);const{transitional:a,paramsSerializer:r,headers:i}=t;a!==void 0&&Fm.assertOptions(a,{si`

### livechat-widget.es.js — location-assign (12 hits)
- L6: ``+i):a.stack=i}catch{}}throw a}}_request(e,t){typeof e=="string"?(t=t||{},t.url=e):t=e||{},t=ld(this.defaults,t);const{transitional:a,paramsSerializer:r,headers:i}=t;a!==void 0&&Fm.assertOptions(a,{si`
- L6: ``+i):a.stack=i}catch{}}throw a}}_request(e,t){typeof e=="string"?(t=t||{},t.url=e):t=e||{},t=ld(this.defaults,t);const{transitional:a,paramsSerializer:r,headers:i}=t;a!==void 0&&Fm.assertOptions(a,{si`
- L6: ``+i):a.stack=i}catch{}}throw a}}_request(e,t){typeof e=="string"?(t=t||{},t.url=e):t=e||{},t=ld(this.defaults,t);const{transitional:a,paramsSerializer:r,headers:i}=t;a!==void 0&&Fm.assertOptions(a,{si`

### livechat-widget.es.js — msg-listener (6 hits)
- L1: `import{aV as aa,w as Pe,f as ma,J as _t,i as z,g as Sa,o as f,a as b,y as Wt,a5 as Zo,e as D,l as K,O as N,u as g,n as X,h as H,la as bB,b2 as il,lb as dz,bz as Wa,lc as Ul,ld as cz,le as cl,lf as g5,`
- L6653: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),Mt(this,Va).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),docum`
- L6653: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),Mt(this,Va).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),docum`

### livechat-widget.es.js — open-redirect (4 hits)
- L15: ``);this.eventName="",this.dataLines=[];try{const r=JSON.parse(a),i=typeof r=="object"&&r!==null?r:{data:r};this.onEvent({...i,event:t})}catch{this.onEvent({event:"error",message:"The chat stream retur`
- L6648: `For more information see: https://developer.mozilla.org/en-US/docs/Web/Security/Secure_Contexts`),Ts(this,nn,e)}};El=new WeakMap,Ho=new WeakMap,au=new WeakMap,ru=new WeakMap,el=new WeakMap,ou=new Weak`
- L7883: `3. "-" cannot repeat`);Ja.customSchemes.push([e,t])}function Gje(){Ja.scanner=jje(Ja.customSchemes);for(let e=0;e<Ja.tokenQueue.length;e++)Ja.tokenQueue[e][1]({scanner:Ja.scanner});Ja.parser=Hje(Ja.sc`

### livechat-widget.es.js — outerHTML (1 hits)
- L8711: ``);t.setAttribute(_d,""),t.innerHTML=o}};function qI(e){e()}function JD(e,t){var a=typeof t=="function"?t:hg;if(e.length===0)a();else{var r=qI;Vt.mutateApproach===got&&(r=fs.requestAnimationFrame||qI)`

### livechat-widget.es.js — postMessage-wild (2 hits)
- L1: `import{aV as aa,w as Pe,f as ma,J as _t,i as z,g as Sa,o as f,a as b,y as Wt,a5 as Zo,e as D,l as K,O as N,u as g,n as X,h as H,la as bB,b2 as il,lb as dz,bz as Wa,lc as Ul,ld as cz,le as cl,lf as g5,`
- L8155: `schedule();})();<\/script>`;function GS(e,t,a){const r=e.toLowerCase().lastIndexOf(t);return r===-1?null:`${e.slice(0,r)}${a}${e.slice(r)}`}function jKe(e){return _R(e,"mcp-app-chrome")==="none"}funct`

### livechat-widget.es.js — srcdoc (2 hits)
- L8155: `schedule();})();<\/script>`;function GS(e,t,a){const r=e.toLowerCase().lastIndexOf(t);return r===-1?null:`${e.slice(0,r)}${a}${e.slice(r)}`}function jKe(e){return _R(e,"mcp-app-chrome")==="none"}funct`
- L8155: `schedule();})();<\/script>`;function GS(e,t,a){const r=e.toLowerCase().lastIndexOf(t);return r===-1?null:`${e.slice(0,r)}${a}${e.slice(r)}`}function jKe(e){return _R(e,"mcp-app-chrome")==="none"}funct`

### livechat-widget.es.js — window.name (283 hits)
- L1: `import{aV as aa,w as Pe,f as ma,J as _t,i as z,g as Sa,o as f,a as b,y as Wt,a5 as Zo,e as D,l as K,O as N,u as g,n as X,h as H,la as bB,b2 as il,lb as dz,bz as Wa,lc as Ul,ld as cz,le as cl,lf as g5,`
- L1: `import{aV as aa,w as Pe,f as ma,J as _t,i as z,g as Sa,o as f,a as b,y as Wt,a5 as Zo,e as D,l as K,O as N,u as g,n as X,h as H,la as bB,b2 as il,lb as dz,bz as Wa,lc as Ul,ld as cz,le as cl,lf as g5,`
- L1: `import{aV as aa,w as Pe,f as ma,J as _t,i as z,g as Sa,o as f,a as b,y as Wt,a5 as Zo,e as D,l as K,O as N,u as g,n as X,h as H,la as bB,b2 as il,lb as dz,bz as Wa,lc as Ul,ld as cz,le as cl,lf as g5,`

### nwra-spa-js/docs-helper.js — window.name (1 hits)
- L1: `(function(){try{var e=typeof window<"u"?window:typeof global<"u"?global:typeof globalThis<"u"?globalThis:typeof self<"u"?self:{};e.SENTRY_RELEASE={id:"600eac404ebc2b28a65766ec284cb7a385ba81f6"};var n=`

### nwra-spa-js/index.js — atob (4 hits)
- L10: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),g(this,p).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),documen`
- L10: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),g(this,p).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),documen`
- L10: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),g(this,p).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),documen`

### nwra-spa-js/index.js — document.cookie (5 hits)
- L10: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),g(this,p).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),documen`
- L10: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),g(this,p).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),documen`
- L10: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),g(this,p).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),documen`

### nwra-spa-js/index.js — location-assign (12 hits)
- L5: `For more information see: https://developer.mozilla.org/en-US/docs/Web/Security/Secure_Contexts`),N(this,E,e)}async init(e={}){var n;if(this.didInitialize)throw new Error("A 'Keycloak' instance can on`
- L5: `For more information see: https://developer.mozilla.org/en-US/docs/Web/Security/Secure_Contexts`),N(this,E,e)}async init(e={}){var n;if(this.didInitialize)throw new Error("A 'Keycloak' instance can on`
- L5: `For more information see: https://developer.mozilla.org/en-US/docs/Web/Security/Secure_Contexts`),N(this,E,e)}async init(e={}){var n;if(this.didInitialize)throw new Error("A 'Keycloak' instance can on`

### nwra-spa-js/index.js — msg-listener (3 hits)
- L10: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),g(this,p).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),documen`
- L10: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),g(this,p).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),documen`
- L10: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),g(this,p).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),documen`

### nwra-spa-js/index.js — open-redirect (1 hits)
- L5: `For more information see: https://developer.mozilla.org/en-US/docs/Web/Security/Secure_Contexts`),N(this,E,e)}async init(e={}){var n;if(this.didInitialize)throw new Error("A 'Keycloak' instance can on`

### nwra-spa-js/main.js — atob (2 hits)
- L6375: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),It(this,cr).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),docum`
- L6375: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),It(this,cr).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),docum`

### nwra-spa-js/main.js — document.cookie (4 hits)
- L6375: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),It(this,cr).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),docum`
- L6375: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),It(this,cr).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),docum`
- L7250: `Caused by: `,SD=Symbol("causeStack");function $At(e,t){const n=be.hasOwnProp(e,SD)&&e[SD];return n&&t.endsWith(n)?t.length-n.length:-1}function OAt(e,t){try{const n=t&&t.stack;if(typeof n!="string"||!`

### nwra-spa-js/main.js — iframe-src (4 hits)
- L7283: `(found in ${t0(e)})`},P8t=(e,t)=>{const{errorHandler:n}=e.config;e.config.errorHandler=(r,o,i)=>{var u;const a=t0(o,!1),s=o?O8t(o):"",l={componentName:a,lifecycleHook:i,trace:s};if((t==null?void 0:t.a`
- L7301: `${t.slice(-4)}`}function mj(e){if(!e||typeof e!="object")return null;const t=e[Ia];return t&&typeof t=="object"&&(t.file||t.first_name||t.last_name)?t:e.file||e.first_name||e.last_name?e:null}function`
- L7334: `}`;var hn=bW(function(){return zn(ae,kt+"return "+Ze).apply(n,ye)});if(hn.source=Ze,IP(hn))throw hn;return hn}function H6e(m){return Xn(m).toLowerCase()}function G6e(m){return Xn(m).toUpperCase()}func`

### nwra-spa-js/main.js — innerHTML (17 hits)
- L14: `**/function aw(e,t,n,r){try{return r?e(...r):e()}catch(o){sw(o,t,n)}}function ps(e,t,n,r){if(en(e)){const o=aw(e,t,n,r);return o&&Cle(o)&&o.catch(i=>{sw(i,t,n,void 0,!0)}),o}if(Ct(e)){const o=[];for(l`
- L18: `**/let T5;const Iq=typeof window<"u"&&window.trustedTypes;if(Iq)try{T5=Iq.createPolicy("vue",{createHTML:e=>e})}catch{}const Gue=T5?e=>T5.createHTML(e):e=>e,tBe="http://www.w3.org/2000/svg",nBe="http:`
- L1971: ``)}this.styleElement.innerHTML=r}},hasBreakpoints:function(){return vL(this.template)==="object"},getAriaLabel:function(t){return this.$primevue.config.locale.aria?this.$primevue.config.locale.aria[t]`

### nwra-spa-js/main.js — location-assign (10 hits)
- L6370: `For more information see: https://developer.mozilla.org/en-US/docs/Web/Security/Secure_Contexts`),yf(this,vl,t)}};ed=new WeakMap,ga=new WeakMap,Wv=new WeakMap,qv=new WeakMap,Ku=new WeakMap,Kv=new Weak`
- L6370: `For more information see: https://developer.mozilla.org/en-US/docs/Web/Security/Secure_Contexts`),yf(this,vl,t)}};ed=new WeakMap,ga=new WeakMap,Wv=new WeakMap,qv=new WeakMap,Ku=new WeakMap,Kv=new Weak`
- L6370: `For more information see: https://developer.mozilla.org/en-US/docs/Web/Security/Secure_Contexts`),yf(this,vl,t)}};ed=new WeakMap,ga=new WeakMap,Wv=new WeakMap,qv=new WeakMap,Ku=new WeakMap,Kv=new Weak`

### nwra-spa-js/main.js — msg-listener (4 hits)
- L6375: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),It(this,cr).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),docum`
- L6375: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),It(this,cr).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),docum`
- L6375: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),It(this,cr).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),docum`

### nwra-spa-js/main.js — open-redirect (3 hits)
- L27: `*/var HF="store";function nu(e){return e===void 0&&(e=null),fr(e!==null?e:HF)}function EVe(e,t){return e.filter(t)[0]}function N5(e,t){if(t===void 0&&(t=[]),e===null||typeof e!="object")return e;var n`
- L6370: `For more information see: https://developer.mozilla.org/en-US/docs/Web/Security/Secure_Contexts`),yf(this,vl,t)}};ed=new WeakMap,ga=new WeakMap,Wv=new WeakMap,qv=new WeakMap,Ku=new WeakMap,Kv=new Weak`
- L7334: `}`;var hn=bW(function(){return zn(ae,kt+"return "+Ze).apply(n,ye)});if(hn.source=Ze,IP(hn))throw hn;return hn}function H6e(m){return Xn(m).toLowerCase()}function G6e(m){return Xn(m).toUpperCase()}func`

### nwra-spa-js/main.js — outerHTML (1 hits)
- L8770: ``);t.setAttribute(Qp,""),t.innerHTML=o}};function Jae(e){e()}function E$e(e,t){const n=typeof t=="function"?t:yI;if(e.length===0)n();else{let r=Jae;Pt.mutateApproach===WEn&&(r=jd.requestAnimationFrame`

### nwra-spa-js/main.js — postMessage-wild (1 hits)
- L7247: ``,EIt={root:function(t){var n=t.props;return["p-image p-component",{"p-image-preview":n.preview}]},previewMask:"p-image-preview-mask",previewIcon:"p-image-preview-icon",mask:"p-image-mask p-overlay-ma`

### nwra-spa-js/main.js — script-inject (1 hits)
- L8773: `In order to be iterable, non-array objects must have a [Symbol.iterator]() method.`)}()}function fe(ie,ee){(ee==null||ee>ie.length)&&(ee=ie.length);for(var P=0,J=Array(ee);P<ee;P++)J[P]=ie[P];return J`

### nwra-spa-js/main.js — window.name (505 hits)
- L2: `var M4e=Object.defineProperty;var F4e=(e,t,n)=>t in e?M4e(e,t,{enumerable:!0,configurable:!0,writable:!0,value:n}):e[t]=n;var Ha=(e,t,n)=>F4e(e,typeof t!="symbol"?t+"":t,n);import{_ as Ie,a as K1,l as`
- L14: `**/function aw(e,t,n,r){try{return r?e(...r):e()}catch(o){sw(o,t,n)}}function ps(e,t,n,r){if(en(e)){const o=aw(e,t,n,r);return o&&Cle(o)&&o.catch(i=>{sw(i,t,n,void 0,!0)}),o}if(Ct(e)){const o=[];for(l`
- L14: `**/function aw(e,t,n,r){try{return r?e(...r):e()}catch(o){sw(o,t,n)}}function ps(e,t,n,r){if(en(e)){const o=aw(e,t,n,r);return o&&Cle(o)&&o.catch(i=>{sw(i,t,n,void 0,!0)}),o}if(Ct(e)){const o=[];for(l`

### nwra-spa-js/upload-panel.js — window.name (1 hits)
- L1: `import{_ as te,G as ie,w as z,f as se,c as h,l as g,u as o,Q as G,h as y,i as m,L as ne,o as v,ab as de,b as f,e as u,A as $,a4 as ue,x as U,a1 as ce,a as S,F as pe,q as re,t as I,gm as me,ex as fe,d `

### oauth-at2-main.js — atob (2 hits)
- L6375: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),It(this,cr).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),docum`
- L6375: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),It(this,cr).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),docum`

### oauth-at2-main.js — document.cookie (4 hits)
- L6375: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),It(this,cr).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),docum`
- L6375: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),It(this,cr).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),docum`
- L7250: `Caused by: `,jL=Symbol("causeStack");function n2t(e,t){const n=be.hasOwnProp(e,jL)&&e[jL];return n&&t.endsWith(n)?t.length-n.length:-1}function r2t(e,t){try{const n=t&&t.stack;if(typeof n!="string"||!`

### oauth-at2-main.js — iframe-src (4 hits)
- L7283: `(found in ${Jv(e)})`},oDt=(e,t)=>{const{errorHandler:n}=e.config;e.config.errorHandler=(r,o,i)=>{var u;const a=Jv(o,!1),s=o?rDt(o):"",l={componentName:a,lifecycleHook:i,trace:s};if((t==null?void 0:t.a`
- L7327: `${t.slice(-4)}`}function RU(e){if(!e||typeof e!="object")return null;const t=e[ns];return t&&typeof t=="object"&&(t.file||t.first_name||t.last_name)?t:e.file||e.first_name||e.last_name?e:null}function`
- L7327: `${t.slice(-4)}`}function RU(e){if(!e||typeof e!="object")return null;const t=e[ns];return t&&typeof t=="object"&&(t.file||t.first_name||t.last_name)?t:e.file||e.first_name||e.last_name?e:null}function`

### oauth-at2-main.js — innerHTML (17 hits)
- L14: `**/function K1(e,t,n,r){try{return r?e(...r):e()}catch(o){Y1(o,t,n)}}function fs(e,t,n,r){if(en(e)){const o=K1(e,t,n,r);return o&&bse(o)&&o.catch(i=>{Y1(i,t,n,void 0,!0)}),o}if(Ct(e)){const o=[];for(l`
- L18: `**/let K4;const OW=typeof window<"u"&&window.trustedTypes;if(OW)try{K4=OW.createPolicy("vue",{createHTML:e=>e})}catch{}const Ble=K4?e=>K4.createHTML(e):e=>e,TMe="http://www.w3.org/2000/svg",$Me="http:`
- L1971: ``)}this.styleElement.innerHTML=r}},hasBreakpoints:function(){return B5(this.template)==="object"},getAriaLabel:function(t){return this.$primevue.config.locale.aria?this.$primevue.config.locale.aria[t]`

### oauth-at2-main.js — location-assign (10 hits)
- L6370: `For more information see: https://developer.mozilla.org/en-US/docs/Web/Security/Secure_Contexts`),hf(this,bl,t)}};Xc=new WeakMap,ma=new WeakMap,Uv=new WeakMap,jv=new WeakMap,Hu=new WeakMap,zv=new Weak`
- L6370: `For more information see: https://developer.mozilla.org/en-US/docs/Web/Security/Secure_Contexts`),hf(this,bl,t)}};Xc=new WeakMap,ma=new WeakMap,Uv=new WeakMap,jv=new WeakMap,Hu=new WeakMap,zv=new Weak`
- L6370: `For more information see: https://developer.mozilla.org/en-US/docs/Web/Security/Secure_Contexts`),hf(this,bl,t)}};Xc=new WeakMap,ma=new WeakMap,Uv=new WeakMap,jv=new WeakMap,Hu=new WeakMap,zv=new Weak`

### oauth-at2-main.js — msg-listener (4 hits)
- L6375: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),It(this,cr).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),docum`
- L6375: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),It(this,cr).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),docum`
- L6375: `For more information see: https://www.keycloak.org/securing-apps/javascript-adapter#_modern_browsers`),It(this,cr).enable=!1,this.silentCheckSsoFallback&&(this.silentCheckSsoRedirectUri=void 0)),docum`

### oauth-at2-main.js — open-redirect (3 hits)
- L27: `*/var oF="store";function Ql(e){return e===void 0&&(e=null),fr(e!==null?e:oF)}function ZFe(e,t){return e.filter(t)[0]}function n5(e,t){if(t===void 0&&(t=[]),e===null||typeof e!="object")return e;var n`
- L6370: `For more information see: https://developer.mozilla.org/en-US/docs/Web/Security/Secure_Contexts`),hf(this,bl,t)}};Xc=new WeakMap,ma=new WeakMap,Uv=new WeakMap,jv=new WeakMap,Hu=new WeakMap,zv=new Weak`
- L7327: `${t.slice(-4)}`}function RU(e){if(!e||typeof e!="object")return null;const t=e[ns];return t&&typeof t=="object"&&(t.file||t.first_name||t.last_name)?t:e.file||e.first_name||e.last_name?e:null}function`

### oauth-at2-main.js — outerHTML (1 hits)
- L8763: ``);t.setAttribute(Qp,""),t.innerHTML=o}};function Hie(e){e()}function ZAe(e,t){const n=typeof t=="function"?t:nI;if(e.length===0)n();else{let r=Hie;Pt.mutateApproach===KSn&&(r=Fd.requestAnimationFrame`

### oauth-at2-main.js — postMessage-wild (1 hits)
- L7247: ``,Zkt={root:function(t){var n=t.props;return["p-image p-component",{"p-image-preview":n.preview}]},previewMask:"p-image-preview-mask",previewIcon:"p-image-preview-icon",mask:"p-image-mask p-overlay-ma`

### oauth-at2-main.js — script-inject (1 hits)
- L8766: `In order to be iterable, non-array objects must have a [Symbol.iterator]() method.`)}()}function fe(ie,ee){(ee==null||ee>ie.length)&&(ee=ie.length);for(var P=0,J=Array(ee);P<ee;P++)J[P]=ie[P];return J`

### oauth-at2-main.js — window.name (470 hits)
- L2: `var c6e=Object.defineProperty;var d6e=(e,t,n)=>t in e?c6e(e,t,{enumerable:!0,configurable:!0,writable:!0,value:n}):e[t]=n;var Ua=(e,t,n)=>d6e(e,typeof t!="symbol"?t+"":t,n);import{_ as Ae,a as N1,l as`
- L14: `**/function K1(e,t,n,r){try{return r?e(...r):e()}catch(o){Y1(o,t,n)}}function fs(e,t,n,r){if(en(e)){const o=K1(e,t,n,r);return o&&bse(o)&&o.catch(i=>{Y1(i,t,n,void 0,!0)}),o}if(Ct(e)){const o=[];for(l`
- L14: `**/function K1(e,t,n,r){try{return r?e(...r):e()}catch(o){Y1(o,t,n)}}function fs(e,t,n,r){if(en(e)){const o=K1(e,t,n,r);return o&&bse(o)&&o.catch(i=>{Y1(i,t,n,void 0,!0)}),o}if(Ct(e)){const o=[];for(l`

### tokenizer_sdk.js — iframe-src (1 hits)
- L154: `iframe.src = src;`

### tokenizer_sdk.js — msg-listener (1 hits)
- L320: `window.addEventListener("message", onMessage);`

### tokenizer_sdk.js — open-redirect (1 hits)
- L229: `if (url && isSafeUrl(url)) window.open(url, "_blank", "noopener,noreferrer");`

### v2api-common.js — atob (2 hits)
- L1: `webpackJsonp([0],Array(86).concat([function(e,t,n){"use strict";var c=n(717);e.exports=function(){var e=function(e,t){return e.slice(Math.max(e.length-t,0))},t=function(e){return 0===e.length};this.is`
- L1: `webpackJsonp([0],Array(86).concat([function(e,t,n){"use strict";var c=n(717);e.exports=function(){var e=function(e,t){return e.slice(Math.max(e.length-t,0))},t=function(e){return 0===e.length};this.is`

### v2api-common.js — document.referrer (1 hits)
- L1: `webpackJsonp([0],Array(86).concat([function(e,t,n){"use strict";var c=n(717);e.exports=function(){var e=function(e,t){return e.slice(Math.max(e.length-t,0))},t=function(e){return 0===e.length};this.is`

### v2api-common.js — iframe-src (1 hits)
- L1: `webpackJsonp([0],Array(86).concat([function(e,t,n){"use strict";var c=n(717);e.exports=function(){var e=function(e,t){return e.slice(Math.max(e.length-t,0))},t=function(e){return 0===e.length};this.is`

### v2api-common.js — innerHTML (1 hits)
- L1: `webpackJsonp([0],Array(86).concat([function(e,t,n){"use strict";var c=n(717);e.exports=function(){var e=function(e,t){return e.slice(Math.max(e.length-t,0))},t=function(e){return 0===e.length};this.is`

### v2api-common.js — location-assign (4 hits)
- L1: `webpackJsonp([0],Array(86).concat([function(e,t,n){"use strict";var c=n(717);e.exports=function(){var e=function(e,t){return e.slice(Math.max(e.length-t,0))},t=function(e){return 0===e.length};this.is`
- L1: `webpackJsonp([0],Array(86).concat([function(e,t,n){"use strict";var c=n(717);e.exports=function(){var e=function(e,t){return e.slice(Math.max(e.length-t,0))},t=function(e){return 0===e.length};this.is`
- L1: `webpackJsonp([0],Array(86).concat([function(e,t,n){"use strict";var c=n(717);e.exports=function(){var e=function(e,t){return e.slice(Math.max(e.length-t,0))},t=function(e){return 0===e.length};this.is`

### v2api-common.js — script-inject (1 hits)
- L1: `webpackJsonp([0],Array(86).concat([function(e,t,n){"use strict";var c=n(717);e.exports=function(){var e=function(e,t){return e.slice(Math.max(e.length-t,0))},t=function(e){return 0===e.length};this.is`

### v2api-common.js — window.name (12 hits)
- L1: `webpackJsonp([0],Array(86).concat([function(e,t,n){"use strict";var c=n(717);e.exports=function(){var e=function(e,t){return e.slice(Math.max(e.length-t,0))},t=function(e){return 0===e.length};this.is`
- L1: `webpackJsonp([0],Array(86).concat([function(e,t,n){"use strict";var c=n(717);e.exports=function(){var e=function(e,t){return e.slice(Math.max(e.length-t,0))},t=function(e){return 0===e.length};this.is`
- L1: `webpackJsonp([0],Array(86).concat([function(e,t,n){"use strict";var c=n(717);e.exports=function(){var e=function(e,t){return e.slice(Math.max(e.length-t,0))},t=function(e){return 0===e.length};this.is`

### v2api-vendor.bundle.js — atob (1 hits)
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`

### v2api-vendor.bundle.js — document.cookie (3 hits)
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`

### v2api-vendor.bundle.js — eval (65 hits)
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`

### v2api-vendor.bundle.js — html-untrusted (9 hits)
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`

### v2api-vendor.bundle.js — iframe-src (13 hits)
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`

### v2api-vendor.bundle.js — innerHTML (19 hits)
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`

### v2api-vendor.bundle.js — insertAdjacentHTML (1 hits)
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`

### v2api-vendor.bundle.js — jQuery-html (3 hits)
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`

### v2api-vendor.bundle.js — location-assign (6 hits)
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`

### v2api-vendor.bundle.js — msg-listener (4 hits)
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`

### v2api-vendor.bundle.js — new Function (9 hits)
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`

### v2api-vendor.bundle.js — ng-bind-html (7 hits)
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`

### v2api-vendor.bundle.js — open-redirect (1 hits)
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`

### v2api-vendor.bundle.js — postMessage-wild (4 hits)
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`

### v2api-vendor.bundle.js — script-inject (9 hits)
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`

### v2api-vendor.bundle.js — srcdoc (1 hits)
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`

### v2api-vendor.bundle.js — window.name (125 hits)
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`
- L1: `!function(A){function e(A){Q=A;for(var e=0;e<p.length;e++)p[e].call(null,A)}function t(A){return+A+""===A?+A:A}function n(A){if("idle"!==Q)throw new Error("check() is only allowed in idle status");ret`

