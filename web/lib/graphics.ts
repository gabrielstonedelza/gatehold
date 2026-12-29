/** No graphics card, as in many virtual machines: the processor draws everything, and has little time left for the page. */
export function drawnByProcessor(gl: WebGLRenderingContext | WebGL2RenderingContext): boolean {
  const names = gl.getExtension("WEBGL_debug_renderer_info");
  return /swiftshader|llvmpipe|softpipe|software|basic render/i.test(String(gl.getParameter(names?.UNMASKED_RENDERER_WEBGL ?? gl.RENDERER)));
}

let known: boolean | undefined;

/** The same for the whole page. A browser that cannot draw in 3D at all has no graphics card either. */
export function isPlain(): boolean {
  if (known !== undefined) return known;
  const gl = document.createElement("canvas").getContext("webgl2");
  known = !gl || drawnByProcessor(gl);
  gl?.getExtension("WEBGL_lose_context")?.loseContext();
  return known;
}
