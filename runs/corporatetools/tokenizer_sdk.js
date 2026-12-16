/**
 * Tokenizer SDK v1
 * Lightweight wrapper for embedding Tokenizer payment forms via iframe.
 * Zero dependencies. Vanilla JS.
 *
 * Usage (callbacks):
 *   var t = Tokenizer.create({ token: "...", container: "#pay", baseUrl: "https://...",
 *     onSuccess: function(data) { console.log(data); },
 *     onError: function(err) { console.error(err); }
 *   });
 *   t.submit();
 *
 * Usage (Promise):
 *   t.submit().then(function(data) { ... }).catch(function(err) { ... });
 *
 * Minted with billingAddress.fromHost: true (portal or signup view; card only):
 *   t.setBillingAddress({ address1: "...", city: "...", state: "FL", zip: "...", country: "US" });
 *
 * Minted with billingAddress.reviewByHost: true (portal or signup view):
 *   Tokenizer.create({ ...,
 *     onAddressReview: function(review) {
 *       // review = { address: {...}, card_last4: "4242" }
 *       t.confirmAddress();            // send the card with the address as entered
 *       t.confirmAddress(suggested);   // or with this address instead
 *       t.cancelAddressReview();       // or go back to the form
 *     }
 *   });
 *
 * One wallet button (a token allowing only apple_pay or only google_pay):
 *   Tokenizer.create({ ..., layout: "button",
 *     onError: function(err) { if (err.code === "WALLET_UNAVAILABLE") hideSlot(); }
 *   });
 *
 * An error's message is written for the customer and may be shown as it is; match on its code.
 * options.title names the iframe for screen readers ("Payment form", or the wallet in the button layout).
 * A full form that offers a wallet beside a card passes wallet: true (or paymentTypes naming apple_pay or
 * google_pay), so its frame may open the wallet's window and call the wallet.
 *
 * A wallet's sheet (Google Pay's sheet, the Apple Pay window) is reported while it is open, before any approval,
 * in every layout. Keep the iframe mounted meanwhile, or an approval there can't reach the page:
 *   Tokenizer.create({ ..., onSheet: function(sheet) { holdCheckout(sheet.open); } });  // { paymentType, open }
 */
(function (root) {
  "use strict";

  var NS = "tokenizer";
  // Pre-1.0: the API is still moving (Promise submit, onValidationError and
  // initialHeight all landed after this file was first written). Bump on every
  // change to this file; 1.0.0 is reserved for the first stable, pinnable API.
  var VERSION = "0.9.0";
  // "new" and "signup" load the same form; what it offers follows from the
  // token. Both paths are kept so existing integrations need no change.
  var IFRAME_PATHS = {
    new: "/embed/v1/payment_method_form",
    signup: "/embed/v1/signup_form",
    verify_cvv: "/embed/v1/cvv_verification_form"
  };
  var DEFAULT_TIMEOUT_MS = 15000;
  // Iframes default to 150px in every browser. Start at a workable form height so a
  // dropped or delayed resize message never leaves the form in a scrolling sliver.
  var DEFAULT_INITIAL_HEIGHT_PX = 500;
  // The CVV view is one field inline in a checkout, so starting it at the card
  // form's height made it open 450px tall and then collapse when the first
  // resize landed. 63px is what the compact view reports once it settles:
  // a 38.5px input (2.75rem, rem being 14px inside the form) and its 4px
  // focus-ring inset make a 47px page, and embed_protocol.js adds its 16px
  // resize padding. Measured with the portal theme applied. The standalone CVV
  // view, or an error line under the field, grows into place from here.
  var VIEW_INITIAL_HEIGHT_PX = { verify_cvv: 63 };
  // layout: "button" shows only the wallet's own 48px button. It reports its height with no padding.
  var LAYOUT_INITIAL_HEIGHT_PX = { button: 48 };
  // The iframe's accessible name (options.title overrides it): the payment form, or in the button layout the wallet
  // the form names in its ready message.
  var DEFAULT_IFRAME_TITLE = "Payment form";
  var BUTTON_IFRAME_TITLE = "Payment button";
  var WALLET_IFRAME_TITLES = { apple_pay: "Apple Pay", google_pay: "Google Pay" };
  // onError's message is shown to customers as it is, so the load timeout says what happened in their words.
  var LOAD_TIMEOUT_MESSAGE = "The payment form didn't load. Try again.";
  var NOT_READY_MESSAGE = "The payment form isn't ready yet. Try again in a moment.";
  var GENERIC_ERROR_MESSAGE = "Something went wrong. Please try again.";
  // The full form sends it when it drops a wallet; the button layout when its wallet can't show.
  var WALLET_UNAVAILABLE = "WALLET_UNAVAILABLE";
  // A submit() the page itself ends (a newer submit(), cancelAddressReview(), destroy()) is rejected with CANCELLED
  // and never reaches onError. These messages say which call ended it, for the page's developers; the page started
  // that call, so it has nothing to show the customer.
  var SUPERSEDED_MESSAGE = "Superseded by a newer submit() call.";
  var REVIEW_CANCELED_MESSAGE = "Address review canceled by cancelAddressReview().";
  var DESTROYED_MESSAGE = "The form was destroyed by destroy().";
  // Every embed frame keeps this sandbox. A wallet form adds WALLET_SANDBOX_FLAGS (walletForm).
  var SANDBOX = "allow-scripts allow-forms allow-same-origin";
  var WALLET_SANDBOX_FLAGS = "allow-popups allow-popups-to-escape-sandbox";
  var WALLET_PAYMENT_TYPES = ["apple_pay", "google_pay"];
  var ADDRESS_PARTS = ["address1", "address2", "city", "state", "zip", "country"];

  // Whether the page named this form a wallet form: the button layout, wallet: true, or paymentTypes naming
  // apple_pay or google_pay. Only a wallet form's frame may open popups (SANDBOX, WALLET_SANDBOX_FLAGS).
  function walletForm(options) {
    if (options.layout === "button" || options.wallet === true) return true;
    return Array.isArray(options.paymentTypes) && options.paymentTypes.some(function (paymentType) {
      return WALLET_PAYMENT_TYPES.indexOf(String(paymentType).toLowerCase()) !== -1;
    });
  }

  function create(options) {
    if (!options) throw new Error("Tokenizer.create: options required");
    if (!options.token) throw new Error("Tokenizer.create: options.token required");
    if (!options.baseUrl) throw new Error("Tokenizer.create: options.baseUrl required");
    if (!options.container) throw new Error("Tokenizer.create: options.container required");

    var container = typeof options.container === "string"
      ? document.querySelector(options.container)
      : options.container;
    if (!container) throw new Error("Tokenizer.create: container not found: " + options.container);

    var view = options.view || "new";
    var path = IFRAME_PATHS[view];
    if (!path) throw new Error("Tokenizer.create: unknown view '" + view + "'.");

    var baseOrigin;
    try { baseOrigin = new URL(options.baseUrl).origin; } catch (e) {
      throw new Error("Tokenizer.create: invalid baseUrl: " + options.baseUrl);
    }

    var callbacks = {
      onReady: options.onReady || noop,
      onSuccess: options.onSuccess || noop,
      onError: options.onError || noop,
      onResize: options.onResize || noop,
      onLoading: options.onLoading || noop,
      onSheet: options.onSheet || noop,
      onValidationError: options.onValidationError || noop,
      // No default: a form minted with reviewByHost waits for an answer, so
      // with nobody to give one the review is canceled straight away.
      onAddressReview: options.onAddressReview || null
    };

    var destroyed = false;
    var ready = false;
    var timeoutId = null;
    var pendingSubmit = null;
    // The latest address passed to setBillingAddress, re-sent each time the
    // form says it is ready, so it can be set before the iframe has loaded.
    var billingAddress = null;

    var src = options.baseUrl.replace(/\/+$/, "") + path + "?token=" + encodeURIComponent(options.token);
    if (options.recurring) {
      src += "&recurring=" + encodeURIComponent(options.recurring === true ? "1" : options.recurring);
    }
    if (options.layout) {
      src += "&layout=" + encodeURIComponent(options.layout);
    }

    var iframe = document.createElement("iframe");
    iframe.src = src;
    // A card or ACH form keeps the sandbox as it is. Only a form the page names as a wallet form may open popups:
    // a framed Apple Pay sheet opens in a window on the embed's own hostname, which the sandbox would otherwise
    // block, and that window must not inherit the sandbox. Needs a check on a Safari device: if Apple Pay can't run
    // in a sandboxed frame, relax the sandbox further for wallet forms only, never for card or ACH forms.
    var wallet = walletForm(options);
    iframe.sandbox = wallet ? SANDBOX + " " + WALLET_SANDBOX_FLAGS : SANDBOX;
    iframe.title = options.title || (options.layout === "button" ? BUTTON_IFRAME_TITLE : DEFAULT_IFRAME_TITLE);
    // allow="payment" lets a cross-origin frame call Apple Pay and Google Pay, so only a wallet form gets it. A card
    // or ACH frame keeps an empty allow list.
    iframe.setAttribute("allow", wallet ? "payment" : "");
    if (wallet) iframe.setAttribute("allowpaymentrequest", "true");
    iframe.style.border = "none";
    iframe.style.width = "100%";
    iframe.style.display = "block";
    iframe.style.height = (typeof options.initialHeight === "number"
      ? options.initialHeight
      : LAYOUT_INITIAL_HEIGHT_PX[options.layout] || VIEW_INITIAL_HEIGHT_PX[view] || DEFAULT_INITIAL_HEIGHT_PX) + "px";

    function onMessage(event) {
      if (destroyed) return;
      if (event.origin !== baseOrigin) return;
      // Only this instance's own iframe. Every embed iframe on the page shares
      // baseOrigin, so with two open (a card form and a CVV field on one
      // checkout) the origin alone would let each instance act on the other's
      // resize, success, error and address review messages.
      if (event.source !== iframe.contentWindow) return;
      var data = event.data;
      if (!data || data._ns !== NS) return;

      switch (data.type) {
        case NS + ":ready":
          ready = true;
          clearLoadTimeout();
          nameWalletButton(data.payload || {});
          callbacks.onReady(data.payload || {});
          sendAck();
          if (billingAddress) sendCommand("set_billing_address", billingAddress);
          break;
        case NS + ":success":
          var successPayload = data.payload || {};
          callbacks.onSuccess(successPayload);
          if (pendingSubmit) { pendingSubmit.resolve(successPayload); pendingSubmit = null; }
          break;
        case NS + ":error":
          var errorPayload = data.payload || {};
          callbacks.onError(errorPayload);
          // A wallet the form can't offer (WALLET_UNAVAILABLE) says nothing about a submit() in flight.
          if (pendingSubmit && errorPayload.code !== WALLET_UNAVAILABLE) {
            pendingSubmit.reject(errorPayload);
            pendingSubmit = null;
          }
          break;
        case NS + ":resize":
          var height = data.payload && data.payload.height;
          if (height) iframe.style.height = height + "px";
          callbacks.onResize(data.payload || {});
          break;
        case NS + ":loading":
          callbacks.onLoading(data.payload || {});
          break;
        case NS + ":sheet":
          var sheetPayload = data.payload || {};
          callbacks.onSheet({ paymentType: String(sheetPayload.paymentType || ""), open: sheetPayload.open === true });
          break;
        case NS + ":validation_error":
          var validationPayload = data.payload || {};
          callbacks.onValidationError(validationPayload);
          if (pendingSubmit) { pendingSubmit.reject(validationPayload); pendingSubmit = null; }
          break;
        case NS + ":address_review":
          onAddressReviewMessage(data.payload || {});
          break;
        case NS + ":open_url":
          var url = data.payload && data.payload.url;
          if (url && isSafeUrl(url)) window.open(url, "_blank", "noopener,noreferrer");
          break;
        default:
          // A message type this SDK version doesn't know (a newer form's) is ignored.
          break;
      }
    }

    // The form waits for an acknowledgement before it gives up on the host, and
    // after it for confirm_address or cancel_review. It is acknowledged here,
    // as it is handed to the page, so the customer has as long as they need
    // over the page's review screen.
    function onAddressReviewMessage(payload) {
      if (!callbacks.onAddressReview) {
        sendCommand("cancel_review");
        if (typeof console !== "undefined" && console.warn) {
          console.warn("[tokenizer] The form asked for an address review, but no onAddressReview callback was given.");
        }
        var unhandled = {
          message: GENERIC_ERROR_MESSAGE,
          code: "ADDRESS_REVIEW_UNHANDLED"
        };
        callbacks.onError(unhandled);
        if (pendingSubmit) { pendingSubmit.reject(unhandled); pendingSubmit = null; }
        return;
      }
      sendCommand("address_review_ack");
      var address = payload.address && typeof payload.address === "object" ? pickAddress(payload.address) : {};
      var last4 = typeof payload.card_last4 === "string" ? payload.card_last4.replace(/\D/g, "").slice(-4) : "";
      callbacks.onAddressReview({ address: address, card_last4: last4 });
    }

    // The button layout shows one wallet's button, so its iframe is named for that wallet.
    function nameWalletButton(payload) {
      if (options.title || options.layout !== "button" || !Array.isArray(payload.paymentTypes)) return;
      var walletTitle = WALLET_IFRAME_TITLES[String(payload.paymentTypes[0] || "").toLowerCase()];
      if (walletTitle) iframe.title = walletTitle;
    }

    function sendAck() {
      if (destroyed || !iframe.contentWindow) return;
      iframe.contentWindow.postMessage(
        { _ns: NS, type: NS + ":ack" },
        baseOrigin
      );
    }

    // Always to the embed service's own origin, never "*", so a payload
    // (set_billing_address) reaches only the iframe this instance created.
    function sendCommand(type, payload) {
      if (destroyed) return;
      if (!iframe.contentWindow) return;
      iframe.contentWindow.postMessage(
        { _ns: NS, type: NS + ":" + type, payload: payload || {} },
        baseOrigin
      );
    }

    // Only the known parts, as text, so nothing else on the object the page
    // passes travels into the iframe.
    function pickAddress(address) {
      var picked = {};
      ADDRESS_PARTS.forEach(function (key) {
        var v = address[key];
        if (typeof v === "number") v = String(v);
        if (typeof v === "string") picked[key] = v;
      });
      return picked;
    }

    function isSafeUrl(url) {
      try { return new URL(url).protocol === "https:"; } catch (_) { return false; }
    }

    function clearLoadTimeout() {
      if (timeoutId) {
        clearTimeout(timeoutId);
        timeoutId = null;
      }
    }

    function startLoadTimeout() {
      var ms = options.timeout || DEFAULT_TIMEOUT_MS;
      if (ms <= 0) return;
      timeoutId = setTimeout(function () {
        if (!ready && !destroyed) {
          callbacks.onError({ message: LOAD_TIMEOUT_MESSAGE, code: "TIMEOUT" });
        }
      }, ms);
    }

    window.addEventListener("message", onMessage);
    container.appendChild(iframe);
    startLoadTimeout();

    return {
      submit: function () {
        if (!ready) {
          var notReady = { message: NOT_READY_MESSAGE, code: "NOT_READY" };
          callbacks.onError(notReady);
          return typeof Promise !== "undefined" ? Promise.reject(notReady) : undefined;
        }
        if (pendingSubmit) {
          pendingSubmit.reject({ message: SUPERSEDED_MESSAGE, code: "CANCELLED" });
        }
        var p;
        if (typeof Promise !== "undefined") {
          p = new Promise(function (resolve, reject) {
            pendingSubmit = { resolve: resolve, reject: reject };
          });
        }
        sendCommand("submit");
        return p;
      },
      reset: function () { sendCommand("reset"); },
      // For a form minted with billingAddress.fromHost: true. Send it
      // whenever the address is known or changes; null clears it.
      setBillingAddress: function (address) {
        if (address !== null && (typeof address !== "object" || Array.isArray(address))) {
          throw new Error("Tokenizer.setBillingAddress: address must be an object or null");
        }
        billingAddress = address ? pickAddress(address) : null;
        if (ready) sendCommand("set_billing_address", billingAddress || {});
      },
      // Answers to onAddressReview. With an address, it replaces the one under
      // review (only the known parts are sent) and the form checks it before
      // sending the card; without one the card goes with the address as it is.
      confirmAddress: function (address) {
        if (address !== undefined && address !== null && (typeof address !== "object" || Array.isArray(address))) {
          throw new Error("Tokenizer.confirmAddress: address must be an object, or omitted");
        }
        sendCommand("confirm_address", address ? { address: pickAddress(address) } : {});
      },
      // The form unlocks with everything still entered. A submit() promise
      // waiting on this attempt is rejected with CANCELLED; onError is not
      // called, since the page chose this.
      cancelAddressReview: function () {
        sendCommand("cancel_review");
        if (pendingSubmit) {
          pendingSubmit.reject({ message: REVIEW_CANCELED_MESSAGE, code: "CANCELLED" });
          pendingSubmit = null;
        }
      },
      destroy: function () {
        if (destroyed) return;
        destroyed = true;
        clearLoadTimeout();
        if (pendingSubmit) {
          pendingSubmit.reject({ message: DESTROYED_MESSAGE, code: "CANCELLED" });
          pendingSubmit = null;
        }
        window.removeEventListener("message", onMessage);
        if (iframe.parentNode) iframe.parentNode.removeChild(iframe);
      }
    };
  }

  function noop() {}

  var Tokenizer = { create: create, version: VERSION };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = Tokenizer;
  } else {
    root.Tokenizer = Tokenizer;
  }
})(typeof globalThis !== "undefined" ? globalThis : typeof window !== "undefined" ? window : this);
