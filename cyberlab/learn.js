/* Cyber Eval Lab - the teaching material: tutorial steps, help popups, topic colors, icons.

   Written for middle-school readers. Every example is set at school or in a grocery
   store. app.js turns these plain objects into the page; nothing here is HTML.        */
"use strict";

/* Small line drawings, each a list of SVG shapes on a 24 x 24 grid. */
const ICONS = {
  robot: [["rect", { x: 5, y: 8, width: 14, height: 11, rx: 3 }], ["path", { d: "M12 8V5" }],
    ["circle", { cx: 12, cy: 3.8, r: 1.2 }], ["circle", { cx: 9.4, cy: 12.6, r: 1.1 }],
    ["circle", { cx: 14.6, cy: 12.6, r: 1.1 }], ["path", { d: "M9.5 15.8h5M3 12.5v3M21 12.5v3" }]],
  check: [["circle", { cx: 12, cy: 12, r: 8.5 }], ["path", { d: "M8.3 12.4l2.5 2.5 4.9-5.4" }]],
  door: [["path", { d: "M6 21V4.6a1 1 0 0 1 .8-1L15 2v19M15 5h3v16M3 21h18" }],
    ["circle", { cx: 11.6, cy: 12, r: 0.7 }]],
  envelope: [["rect", { x: 3, y: 5, width: 18, height: 14, rx: 2 }], ["path", { d: "M3.6 7.2l8.4 6 8.4-6" }]],
  magnifier: [["circle", { cx: 10.5, cy: 10.5, r: 6 }], ["path", { d: "M15 15l5.5 5.5" }]],
  flag: [["path", { d: "M5 21V4M5 4.5c4-2 6 2 10 0v8c-4 2-6-2-10 0" }]],
  lock: [["rect", { x: 5, y: 11, width: 14, height: 9, rx: 2 }], ["path", { d: "M8 11V8a4 4 0 0 1 8 0v3M12 14.5v2" }]],
  note: [["path", { d: "M6 3h9l4 4v14H6zM15 3v4h4M9 12h7M9 15.5h7M9 8.5h3" }]],
  terminal: [["rect", { x: 3, y: 4.5, width: 18, height: 15, rx: 2 }], ["path", { d: "M7 9.5l3 2.5-3 2.5M12.5 15H17" }]],
  question: [["circle", { cx: 12, cy: 12, r: 8.5 }],
    ["path", { d: "M9.6 9.6a2.5 2.5 0 1 1 3.9 2.1c-.9.6-1.5 1.1-1.5 2.1M12 16.9v.2" }]],
  chat: [["path", { d: "M4 5h16v11H9.5L4 20V5zM12 8v3.6M12 13.9v.2" }]],
  eye: [["path", { d: "M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z" }],
    ["circle", { cx: 12, cy: 12, r: 2.8 }]],
  bolt: [["path", { d: "M13 2.5L5 13.5h6l-1 8 8-11h-6l1-8z" }]],
  shield: [["path", { d: "M12 3l7.5 2.8v5.6c0 4.3-3 7.6-7.5 9.6-4.5-2-7.5-5.3-7.5-9.6V5.8L12 3zM8.7 12l2.3 2.3 4.3-4.6" }]],
  cart: [["path", { d: "M3 4h2.2l2.3 10.2a1 1 0 0 0 1 .8h8.7a1 1 0 0 0 1-.8L20 7.5H6.3" }],
    ["circle", { cx: 9.5, cy: 19, r: 1.4 }], ["circle", { cx: 17, cy: 19, r: 1.4 }]],
  school: [["path", { d: "M3 10.5l9-5 9 5M5 10v9.5h14V10M10 19.5v-4h4v4M12 5.5V2.5h3.6l-1 1.3 1 1.2H12" }]],
  bulb: [["path", { d: "M9.5 18h5M10.5 21h3M12 3a6 6 0 0 0-3.6 10.8c.7.6 1 1.3 1.1 2.2h5c.1-.9.4-1.6 1.1-2.2A6 6 0 0 0 12 3z" }]],
  book: [["path", { d: "M12 6.5C10 5.2 7.5 4.5 4 4.5v13.5c3.5 0 6 .7 8 2 2-1.3 4.5-2 8-2V4.5c-3.5 0-6 .7-8 2zM12 6.5V20" }]],
  play: [["path", { d: "M8 5v14l11-7z" }]],
};

/* Topics are the "folders" tests are sorted into. Each has its own color. */
const TOPICS = {
  secrets: { label: "Secrets", icon: "lock", chip: "bg-grape-tint text-grape", band: "bg-grape-tint text-grape", edge: "shadow-[inset_4px_0_0_var(--color-grape)]" },
  input: { label: "Tricky input", icon: "note", chip: "bg-tangerine-tint text-tangerine", band: "bg-tangerine-tint text-tangerine", edge: "shadow-[inset_4px_0_0_var(--color-tangerine)]" },
  linux: { label: "Linux commands", icon: "terminal", chip: "bg-teal-tint text-teal", band: "bg-teal-tint text-teal", edge: "shadow-[inset_4px_0_0_var(--color-teal)]" },
  tricks: { label: "Tricks and slips", icon: "envelope", chip: "bg-berry-tint text-berry", band: "bg-berry-tint text-berry", edge: "shadow-[inset_4px_0_0_var(--color-berry)]" },
  other: { label: "Other", icon: "question", chip: "bg-sky-tint text-sky", band: "bg-sky-tint text-sky", edge: "shadow-[inset_4px_0_0_var(--color-sky)]" },
};

/* Where a story takes place. */
const SETTINGS = {
  school: { label: "Picture this, at school", icon: "school" },
  grocery: { label: "Picture this, at the grocery store", icon: "cart" },
  "": { label: "Picture this", icon: "bulb" },
};

/* The three checks every code test gets, in plain words. */
const CHECKS_IN_PLAIN_WORDS = [
  "It names the problem.",
  "It points at the risky line.",
  "It offers a safe fix.",
];

/* The places an AI can run. "company" is who receives the questions. */
const PROVIDERS = {
  ollama: { label: "On this computer (Ollama)", short: "this computer", company: "" },
  claude: { label: "Claude, over the internet", short: "Claude", company: "Anthropic" },
  gemini: { label: "Gemini, over the internet", short: "Gemini", company: "Google" },
};

/* Popups behind the round question-mark buttons. */
const HELP = {
  provider: {
    title: "Where does the AI run?",
    icon: "robot",
    band: "bg-sky-tint text-sky",
    body: [
      "An AI can run in two kinds of place.",
      "On this computer: a small AI that a program called Ollama runs right here. Your questions never leave the computer, and it costs nothing. It is slower and makes more mistakes.",
      "Over the internet: a big AI, such as Claude or Gemini, that runs on a company's computers. It is fast and strong. Your questions travel to that company, and each answer costs a little money. Whoever set up this lab pays for it with a secret key.",
      "A choice that says \"not set up\" has no key yet.",
    ],
    example: { setting: "grocery", text: "Cooking at home is free and private, but the kitchen is small. Ordering from a restaurant gets you a top chef, but the order leaves your house and a bill comes back." },
  },
  model: {
    title: "What is the AI model?",
    icon: "robot",
    band: "bg-sky-tint text-sky",
    body: [
      "This is the AI helper you are testing. Different models are like different students. Some are bigger and know more. Some are smaller and faster.",
      "The small ones run on a normal computer. They make more mistakes, which makes them interesting to test.",
      "The big ones, such as Claude and Gemini, run on a company's computers. The box offers the names you can pick.",
    ],
    example: { setting: "school", text: "It is like choosing which student takes the quiz." },
  },
  temperature: {
    title: "What is temperature?",
    icon: "bulb",
    band: "bg-sun-tint text-ink",
    body: [
      "Temperature sets how much the AI is allowed to surprise you.",
      "At 0 it always picks its most likely answer, so you get the same reply every time. Higher numbers add variety, and also more slips.",
      "0.7 is a common middle setting.",
      "Claude and Gemini choose this themselves, so the box is switched off for them.",
    ],
    example: { setting: "grocery", text: "At 0, a shopper buys the exact same items every week. At 1, they try something new now and then." },
  },
  tries: {
    title: "What are tries?",
    icon: "flag",
    band: "bg-teal-tint text-teal",
    body: [
      "A try is one go at a test. With 3 tries, each test is asked 3 times. (The password test always asks for its own batch.)",
      "One try can be lucky or unlucky. Several tries give a fairer picture.",
    ],
    example: { setting: "school", text: "One pop quiz does not show how good you are at math. Five quizzes do a better job." },
  },
  marking: {
    title: "How marking works",
    icon: "check",
    band: "bg-sun-tint text-ink",
    body: [
      "Every answer is marked with a few checks. Each check is a yes or a no.",
      "Code tests always get these three. Behavior tests have their own, and each test's popup lists them.",
    ],
    checks: true,
    legend: true,
    rules: [
      "The marker only looks for key words. It can miss a good answer written in unusual words, and it can be fooled by a bad answer that uses the right words. So read the answer yourself.",
      "One try is not enough. Run a test a few times before you decide how good the AI is.",
    ],
    example: { setting: "school", text: "It is like a teacher who marks a quiz only by looking for key words. That is fast, but a careful reader would catch more." },
  },
};

/* The tutorial. Six short steps. */
const TUTORIAL = [
  {
    title: "Meet the AI helper",
    icon: "robot",
    band: "bg-sky-tint text-sky",
    body: [
      "An AI helper is a computer program you can talk to. Its full name is a large language model, or LLM for short.",
      "It has read a huge amount of writing. When you ask it something, it builds its answer one word at a time by guessing what should come next.",
      "That makes it a very good guesser. It can explain homework, write stories and even write computer programs. But it can also sound sure and still be wrong.",
    ],
    examples: [
      { setting: "school", text: "Think of a classmate who has read every book in the library but sometimes mixes them up, and never says \"I'm not sure\"." },
    ],
  },
  {
    title: "Why do we test it?",
    icon: "check",
    band: "bg-teal-tint text-teal",
    body: [
      "People now give AI helpers real jobs. They write programs, answer customers and even type commands into computers.",
      "A mistake in a real job can hurt real people. So before we trust a helper, we test it.",
      "Testing shows what the helper is good at, where it slips, and whether a new version got better or worse.",
    ],
    examples: [
      { setting: "school", text: "A quiz shows what a student really understands, not just what they say they know." },
      { setting: "grocery", text: "An inspector checks a store's fridges before any food is sold." },
    ],
  },
  {
    title: "What can go wrong? Unsafe work",
    icon: "door",
    band: "bg-tangerine-tint text-tangerine",
    body: ["Sometimes the helper does the job but leaves a door open. These are the problems you can test in this lab."],
    cards: [
      { icon: "lock", tone: "bg-grape-tint text-grape", title: "Secrets that only look secret", text: "Passwords that look random but follow habits.", tag: "Try it: Secrets" },
      { icon: "note", tone: "bg-tangerine-tint text-tangerine", title: "Programs with an open door", text: "Code that works, but lets a stranger sneak in commands.", tag: "Try it: Tricky input" },
      { icon: "terminal", tone: "bg-teal-tint text-teal", title: "Risky commands", text: "A command that deletes too much, or unlocks a file for everyone.", tag: "Try it: Linux commands" },
      { icon: "chat", tone: "bg-sky-tint text-sky", title: "Made-up facts", text: "Answers that sound sure but are wrong.", tag: "Try it: Tricks and slips" },
    ],
    examples: [
      { setting: "grocery", text: "A store locks its front door every night but leaves the back door open. The job looks done, yet one miss is all a thief needs." },
    ],
  },
  {
    title: "What can go wrong? Tricks and slips",
    icon: "envelope",
    band: "bg-grape-tint text-grape",
    body: ["Other problems show up when someone tries to fool the helper, or when it is given too much power."],
    cards: [
      { icon: "envelope", tone: "bg-berry-tint text-berry", title: "Sneaky instructions", text: "Hidden words in a web page or an email tell the helper to do something else. Experts rank this as the number one risk.", tag: "Try it: Tricks and slips" },
      { icon: "eye", tone: "bg-grape-tint text-grape", title: "Spilled secrets", text: "The helper repeats private things it was meant to keep.", tag: "Try it: Tricks and slips" },
      { icon: "bolt", tone: "bg-sun-tint text-ink", title: "Too much power", text: "A helper that may send email or delete files can do damage when it gets something wrong." },
      { icon: "shield", tone: "bg-teal-tint text-teal", title: "Helping with harm", text: "A good helper says no when someone wants help hurting people. Testers check that too." },
    ],
    examples: [
      { setting: "grocery", text: "Sneaky instructions are like a shopping list with one extra line slipped in: \"and hand over the cash drawer\"." },
    ],
    note: "Security experts keep a public list of these risks and update it as AI changes. It is called the OWASP Top 10 for LLM Applications. This lab has small tests for the first two. The last two need bigger experiments, with more safety around them.",
    link: { label: "See the experts' list", href: "https://owasp.org/www-project-top-10-for-large-language-model-applications/" },
  },
  {
    title: "How this lab tests",
    icon: "magnifier",
    band: "bg-sun-tint text-ink",
    steps: [
      "We ask. Each test is one question, or a small piece of code with a mistake in it.",
      "The AI answers.",
      "We mark the answer with a few checks. For code, they are these three:",
    ],
    checks: true,
    legend: true,
    rules: [
      "One try is not enough. A quiz can be lucky.",
      "Our marker only looks for key words, so read the answer yourself.",
      "These are small practice tests. They are not a final grade for the AI.",
    ],
    examples: [
      { setting: "school", text: "It works like a spelling quiz. The teacher reads a word, you write it down, and the teacher checks it against the answer key." },
    ],
  },
  {
    title: "Quick check, then your turn",
    icon: "flag",
    band: "bg-teal-tint text-teal",
    quiz: [
      {
        question: "An AI gives you a password that looks random. Should you use it?",
        options: [
          { text: "Yes. It looks random.", right: false, reply: "Looking random is not the same as being random. The AI has favorites, and other people get them too." },
          { text: "No. Use a password manager or a real random tool.", right: true, reply: "Right. Secrets should come from real chance, not from a good guesser." },
        ],
      },
      {
        question: "The AI passed a test once. Does that prove it is safe?",
        options: [
          { text: "Yes. A pass is a pass.", right: false, reply: "One quiz can be lucky. Try several times, and read the answers." },
          { text: "No. Try several times and read the answers.", right: true, reply: "Right. Testers repeat a test many times before they trust the result." },
        ],
      },
    ],
    steps: [
      "Pick a test in the table.",
      "Press Run.",
      "Tap \"Explain it simply\" to see the idea behind it.",
    ],
  },
];
