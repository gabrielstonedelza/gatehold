/** The landing page and the guides as a website of their own, which scripts/site.mjs builds: nobody has a console there. */
export const SITE = process.env.NEXT_PUBLIC_SITE === "1";
/** The folder of the website, such as "/gatehold". */
export const BASE = process.env.NEXT_PUBLIC_BASE ?? "";
export const REPOSITORY = "https://github.com/gabrielstonedelza/gatehold";
export const INSTALL = `curl -fsSL ${REPOSITORY}/releases/latest/download/install.sh | sh`;
