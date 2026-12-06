/* Starting emails for every new workspace. Every flow starts switched off; the owner edits and turns them on. */

export const BTN = (label, href) => `<p style="margin:26px 0;"><a href="${href}" style="display:inline-block;background:{{accent}};color:#ffffff;text-decoration:none;font-weight:600;padding:13px 24px;border-radius:6px;">${label}</a></p>`;

export const FLOW_ORDER = ["welcome", "abandoned", "post_purchase", "winback"];
export const FLOW_PRIORITY = { abandoned: 1, post_purchase: 2, welcome: 3, winback: 4 };

export function defaultFlows() {
  return [
    { kind: "welcome", name: "Welcome", needs_consent: 1, steps: [
      { delay: 0, subject: "Welcome to {{store_name}}", preheader: "Thanks for signing up. Here's where to start.", html:
        `<p>Hi {{first_name}},</p><p>Thanks for signing up to hear from {{store_name}}. You'll be the first to know about new products and offers.</p><p>Not sure where to start? Reply to this email and tell us what you're looking for. A real person reads every reply.</p>${BTN("Visit the store", "{{shop_url}}")}` },
      { delay: 72, subject: "Our most popular picks", preheader: "What other customers buy first.", html:
        `<p>Hi {{first_name}},</p><p>If you're still deciding, here's a tip: start with what most customers pick first. You'll find our best sellers on the front page of the store.</p>${BTN("See the best sellers", "{{shop_url}}")}<p>Questions about sizes, shipping or returns? Just reply.</p>` },
    ] },
    { kind: "abandoned", name: "Abandoned checkout", needs_consent: 0, steps: [
      { delay: 1, subject: "You left something at checkout", preheader: "Your cart is saved. Pick up where you left off.", html:
        `<p>Hi {{first_name}},</p><p>You started an order with us but didn't finish. Your cart is saved:</p>{{cart_items}}<p>Total: <b>{{cart_total}}</b></p>${BTN("Finish your order", "{{checkout_url}}")}<p>Something stopping you? Reply to this email and we'll help.</p>` },
      { delay: 23, subject: "Still thinking it over?", preheader: "Your cart is still waiting.", html:
        `<p>Hi {{first_name}},</p><p>Your cart is still waiting:</p>{{cart_items}}${BTN("Complete checkout", "{{checkout_url}}")}<p>If you have a question about the product, shipping or returns, reply here and we'll answer it.</p>` },
    ] },
    { kind: "post_purchase", name: "Post-purchase", needs_consent: 0, steps: [
      { delay: 24, subject: "Thanks for your order {{order_name}}", preheader: "Here's what happens next.", html:
        `<p>Hi {{first_name}},</p><p>Thanks for ordering from {{store_name}}. Here's what you got:</p>{{order_items}}<p>You'll get a shipping email as soon as it's on the way. If anything about your order isn't right, reply to this email and we'll fix it.</p>` },
      { delay: 13 * 24, subject: "How is it working out?", preheader: "We'd love to hear from you.", html:
        `<p>Hi {{first_name}},</p><p>It's been about two weeks since your order {{order_name}}. How is it working out?</p><p>If something isn't right, reply and tell us. If you love it, we'd be glad to see you back:</p>${BTN("Shop again", "{{shop_url}}")}` },
    ] },
    { kind: "winback", name: "Winback", needs_consent: 1, steps: [
      { delay: 0, subject: "It's been a while", preheader: "Here's what's new at {{store_name}}.", html:
        `<p>Hi {{first_name}},</p><p>It's been a few months since your last order with {{store_name}}, and a lot has changed in the store since then.</p>${BTN("See what's new", "{{shop_url}}")}<p>Looking for something you can't find? Reply and tell us.</p>` },
      { delay: 7 * 24, subject: "Anything we can help with?", preheader: "Just reply to this email.", html:
        `<p>Hi {{first_name}},</p><p>Last note from us for now. If you need anything from {{store_name}}, reply to this email and we'll help you find it.</p>${BTN("Visit {{store_name}}", "{{shop_url}}")}` },
    ] },
  ];
}

export function starterCampaign() {
  return `<h1 style="font-family:Georgia,serif;font-size:30px;line-height:1.15;margin:0 0 16px;">This week at {{store_name}}</h1>
<p>Hi {{first_name}},</p>
<p>Write your news here: a new product, a how-to, a story from the shop, or an offer.</p>
<p>Keep it short. One clear message and one button works best.</p>
${BTN("Shop now", "{{shop_url}}")}`;
}
