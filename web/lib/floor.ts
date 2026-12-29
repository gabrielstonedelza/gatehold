/**
 * The floor in 3D: agents at their desks, the gate, and the servers and repositories behind it.
 * Draws only what it is told: every packet stands for a call or a code change that was recorded.
 */
import * as THREE from "three";
import { RoomEnvironment } from "three/addons/environments/RoomEnvironment.js";
import { RoundedBoxGeometry } from "three/addons/geometries/RoundedBoxGeometry.js";
import { EffectComposer } from "three/addons/postprocessing/EffectComposer.js";
import { OutputPass } from "three/addons/postprocessing/OutputPass.js";
import { RenderPass } from "three/addons/postprocessing/RenderPass.js";
import { UnrealBloomPass } from "three/addons/postprocessing/UnrealBloomPass.js";

import { drawnByProcessor } from "./graphics";

export type Outcome = "allow" | "alert" | "block";
export type Passing = { from: number; to: number; outcome: Outcome };
export type Colours = Record<"accent" | "lit" | "surface" | "line" | "shell" | "metal" | "dark" | "glass" | "sun" | Outcome, string>;
export type FloorOptions = {
  agents: number;
  targets: ("server" | "repo")[];
  colours: Colours;
  /** In daylight colours do not shine: they are as strong as they are. */
  light: boolean;
  /** Whether bright things shine on what is around them. */
  glow: boolean;
  /** Draws single pictures instead of moving. */
  still: boolean;
  /** Where the names belong, in pixels: first the agents, then the targets. */
  place: (index: number, x: number, y: number) => void;
};

const TYPING = 0.55;
const TO_GATE = 1.15;
const AT_GATE = 0.35;
const TO_TARGET = 0.95;
const AFTER = 1.5;
const TRAIL = 14;
const SHARDS = 22;
/** From the drawing of the shield to its size in the gate. */
const SHIELD = 0.031;
/** From where the camera looks: from the side of the servers, so that the agents show their faces. */
const AZIMUTH = 0.62;
/** How far from the gate the first ones stand, and from one to the next. */
const NEAR = 4.2;
const STEP = 3.5;
/** From one row to the next, also when there are many: then so that no name covers a face. */
const DEEP = 4.6;
const DEEPER = 6;
const CROWD = 4;
/** About how far away the camera is. */
const USUAL = 24;

const ease = (t: number) => (t < 0.5 ? 2 * t * t : 1 - (-2 * t + 2) ** 2 / 2);
const clamp = (t: number) => Math.min(Math.max(t, 0), 1);

type Robot = {
  root: THREE.Group;
  body: THREE.Group;
  head: THREE.Group;
  arms: THREE.Group[];
  eyes: THREE.Mesh[];
  eye: THREE.MeshBasicMaterial;
  screen: THREE.MeshBasicMaterial;
  ring: THREE.MeshBasicMaterial;
  worked: number;
  answered: number;
  outcome: Outcome;
};
type Target = { at: THREE.Vector3; lights: THREE.MeshBasicMaterial[]; ring: THREE.MeshBasicMaterial; hit: number; outcome: Outcome };
type Packet = Passing & { start: number; mesh: THREE.Mesh; trail: THREE.Points; material: THREE.MeshBasicMaterial };

/** Between two pictures where the processor draws them, which may take it a third of its time at most. */
const PLAIN_MS = 125;
const PLAIN_REST = 3;

export class Floor {
  private readonly renderer: THREE.WebGLRenderer;
  /** No graphics card: the processor draws it all, and would have no time left for the page. */
  private readonly plain: boolean;
  /** More of them in a higher picture, which also looks down more steeply. */
  private readonly rows: number;
  private readonly deep: number;
  private readonly height: number;
  private readonly scene = new THREE.Scene();
  private readonly camera = new THREE.PerspectiveCamera(30, 1, 0.1, 120);
  private readonly composer: EffectComposer;
  private readonly bloom: UnrealBloomPass;
  private readonly robots: Robot[] = [];
  private readonly targets: Target[] = [];
  private readonly packets: Packet[] = [];
  /** "lit" is the accent on dark things, which in daylight has to be brighter than on the floor. */
  private readonly tint: Record<"accent" | "lit" | "line" | Outcome, THREE.Color>;
  private readonly base: THREE.MeshBasicMaterial;
  private readonly iris = new THREE.Group();
  private readonly irisLight: THREE.MeshBasicMaterial;
  private readonly frame: THREE.MeshBasicMaterial;
  private readonly scan: THREE.Mesh<THREE.PlaneGeometry, THREE.MeshBasicMaterial>;
  /** Closes the gate for what is refused. */
  private readonly shield = new THREE.Group();
  private readonly cross = new THREE.Group();
  private readonly pane: THREE.MeshBasicMaterial;
  private readonly edge: THREE.MeshBasicMaterial;
  private readonly shards: THREE.InstancedMesh<THREE.TetrahedronGeometry, THREE.MeshBasicMaterial>;
  private readonly glow: THREE.PointLight;
  private readonly size = new THREE.Vector2(1, 1);
  private hit = -10;
  private hitOutcome: Outcome = "allow";
  private request = 0;
  private time = 0;
  private last = 0;
  /** How long the last picture took, where the processor draws them. */
  private took = 0;
  private turn = 0;
  private turnTo = 0;
  private running = false;

  constructor(canvas: HTMLCanvasElement, private readonly options: FloorOptions) {
    const { colours } = options;
    const aspect = canvas.clientWidth / Math.max(canvas.clientHeight, 1);
    this.rows = aspect > 2.1 ? 2 : aspect > 1.7 ? 3 : 4;
    const crowded = this.rows > 2 && Math.max(options.agents, options.targets.length) > CROWD;
    this.deep = crowded ? DEEPER : DEEP;
    this.height = this.rows === 2 ? 0.48 : crowded ? 0.74 : 0.6;
    this.renderer = new THREE.WebGLRenderer({ canvas, antialias: false, powerPreference: "high-performance" });
    this.plain = drawnByProcessor(this.renderer.getContext());
    this.renderer.shadowMap.enabled = !this.plain;
    this.renderer.shadowMap.type = THREE.PCFShadowMap;
    this.renderer.toneMapping = options.light ? THREE.NoToneMapping : THREE.ACESFilmicToneMapping;
    this.tint = {
      accent: new THREE.Color(colours.accent),
      lit: new THREE.Color(colours.lit),
      line: new THREE.Color(colours.line),
      allow: new THREE.Color(colours.allow),
      alert: new THREE.Color(colours.alert),
      block: new THREE.Color(colours.block),
    };
    // Tone mapping darkens it to about the colour of the cards.
    const surface = new THREE.Color(colours.surface).multiplyScalar(options.light ? 1 : 1.9);
    this.scene.background = surface;
    this.scene.fog = new THREE.Fog(surface, 34, 62);
    if (this.plain) this.scene.add(new THREE.HemisphereLight(colours.sun, colours.metal, options.light ? 1.6 : 1.1));
    else {
      const generator = new THREE.PMREMGenerator(this.renderer);
      this.scene.environment = generator.fromScene(new RoomEnvironment(), 0.04).texture;
      this.scene.environmentIntensity = options.light ? 0.42 : 0.32;
      generator.dispose();
    }

    const sun = new THREE.DirectionalLight(colours.sun, options.light ? 1.25 : 1.7);
    sun.position.set(6, 14, 9);
    sun.castShadow = true;
    sun.shadow.mapSize.set(2048, 2048);
    Object.assign(sun.shadow.camera, { left: -16, right: 16, top: 12, bottom: -12, far: 40 });
    sun.shadow.radius = 5;
    sun.shadow.bias = -0.0006;
    this.glow = new THREE.PointLight(this.tint.accent, 30, 14, 1.8);
    this.glow.position.set(0, 2.2, 0);
    this.scene.add(sun, this.glow);

    this.ground();
    this.frame = this.light(this.tint.lit, 1.5);
    this.base = this.light(this.tint.accent, 1.5);
    this.irisLight = this.light(this.tint.lit, 2.2);
    const plane = (width: number, height: number, colour: THREE.Color) => {
      const material = new THREE.MeshBasicMaterial({ color: colour, transparent: true, opacity: 0, side: THREE.DoubleSide, depthWrite: false, blending: this.blending });
      const mesh = new THREE.Mesh(new THREE.PlaneGeometry(width, height), material);
      mesh.rotation.y = Math.PI / 2;
      this.scene.add(mesh);
      return mesh;
    };
    this.gate();
    this.scan = plane(2.9, 0.07, this.tint.accent);
    this.pane = new THREE.MeshBasicMaterial({ transparent: true, opacity: 0, side: THREE.DoubleSide, depthWrite: false });
    this.edge = new THREE.MeshBasicMaterial({ transparent: true, side: THREE.DoubleSide, toneMapped: false });
    this.closing();
    this.shards = new THREE.InstancedMesh(new THREE.TetrahedronGeometry(0.12), this.light(this.tint.block, 1.8), SHARDS);
    this.shards.visible = false;
    this.shards.frustumCulled = false;
    this.scene.add(this.shards);

    for (let n = 0; n < options.agents; n++) this.robots.push(this.robot(n));
    options.targets.forEach((kind, n) => this.targets.push(this.target(kind, n)));

    const buffer = new THREE.WebGLRenderTarget(1, 1, { type: THREE.HalfFloatType, samples: 4 });
    this.composer = new EffectComposer(this.renderer, buffer);
    this.bloom = new UnrealBloomPass(new THREE.Vector2(1, 1), 0.42, 0.55, 0.9);
    this.bloom.enabled = options.glow && !options.light;
    this.composer.addPass(new RenderPass(this.scene, this.camera));
    this.composer.addPass(this.bloom);
    this.composer.addPass(new OutputPass());
  }

  /** Light added to a bright floor cannot be seen. */
  private get blending() {
    return this.options.light ? THREE.NormalBlending : THREE.AdditiveBlending;
  }

  private strength(wanted: number) {
    return this.options.light ? THREE.MathUtils.clamp(wanted, 0.75, 1) : wanted;
  }

  /** Reflections take a processor seconds to prepare, each time that a page with the floor opens. */
  private solid({ roughness, metalness, ...rest }: THREE.MeshStandardMaterialParameters) {
    return this.plain ? new THREE.MeshLambertMaterial(rest) : new THREE.MeshStandardMaterial({ ...rest, roughness, metalness });
  }

  private light(colour: THREE.Color, strength = 1) {
    return new THREE.MeshBasicMaterial({ color: colour.clone().multiplyScalar(this.strength(strength)), toneMapped: false });
  }

  /** Rows as the camera sees them, standing in each other's gaps, so that nobody hides behind anybody. */
  private seat(n: number) {
    const row = n % this.rows;
    const depth = (row - (this.rows - 1) / 2) * this.deep;
    const across = NEAR + (Math.floor(n / this.rows) + (row % 2) / 2) * STEP;
    // In two rows, what is nearer looks so much further out that it would hide the next one behind.
    return { across: this.rows === 2 ? across * (1 - (depth * Math.cos(this.height)) / USUAL) : across, depth };
  }

  private spot(n: number, side: -1 | 1) {
    const { across, depth } = this.seat(n);
    return new THREE.Vector3(
      side * across * Math.cos(AZIMUTH) + depth * Math.sin(AZIMUTH),
      0,
      -side * across * Math.sin(AZIMUTH) + depth * Math.cos(AZIMUTH),
    );
  }

  private ground() {
    const floor = new THREE.Mesh(
      new THREE.CircleGeometry(60, 48),
      this.solid({ color: this.options.light ? new THREE.Color(this.options.colours.surface).lerp(this.tint.line, 0.4) : this.tint.line.clone().multiplyScalar(0.6), roughness: this.options.light ? 0.9 : 0.5, metalness: this.options.light ? 0 : 0.3 }),
    );
    floor.rotation.x = -Math.PI / 2;
    floor.receiveShadow = true;
    const grid = new THREE.GridHelper(80, 80, this.tint.line, this.tint.line);
    grid.position.y = 0.005;
    const lines = grid.material as THREE.Material;
    lines.transparent = true;
    lines.opacity = 0.42;
    this.scene.add(floor, grid);
  }

  /** The logo, as a gate to walk through: two posts, a lintel, and the eye that watches. */
  private gate() {
    const metal = this.solid({ color: this.options.colours.metal, roughness: 0.32, metalness: 0.85 });
    const bar = (w: number, h: number, d: number, y: number, z: number) => {
      const solid = new THREE.Mesh(new RoundedBoxGeometry(w, h, d, 3, 0.05), metal);
      solid.position.set(0, y, z);
      solid.castShadow = true;
      this.scene.add(solid);
    };
    const strip = (w: number, h: number, d: number, x: number, y: number, z: number) => {
      const lit = new THREE.Mesh(new THREE.BoxGeometry(w, h, d), this.frame);
      lit.position.set(x, y, z);
      this.scene.add(lit);
    };
    for (const side of [-1, 1]) {
      bar(0.55, 3.6, 0.42, 1.8, side * 1.7);
      bar(1.1, 0.16, 0.9, 0.08, side * 1.7);
      for (const face of [-0.29, 0.29]) strip(0.02, 3.3, 0.09, face, 1.75, side * 1.7);
      strip(0.08, 3.3, 0.02, 0, 1.75, side * 1.48);
    }
    bar(0.62, 0.42, 5, 3.78, 0);
    for (const face of [-0.325, 0.325]) strip(0.02, 0.09, 4.7, face, 3.78, 0);
    const base = new THREE.Mesh(new THREE.RingGeometry(2.5, 2.56, 64), this.base);
    base.rotation.x = -Math.PI / 2;
    base.position.y = 0.012;
    this.scene.add(base);

    const shell = new THREE.Mesh(new THREE.SphereGeometry(0.32, 32, 24), this.solid({ color: this.options.colours.glass, roughness: 0.12, metalness: 0.7 }));
    const pupil = new THREE.Mesh(new THREE.SphereGeometry(0.13, 24, 16), this.irisLight);
    pupil.position.z = 0.23;
    const lid = new THREE.Mesh(new THREE.TorusGeometry(0.42, 0.018, 8, 48), this.irisLight);
    this.iris.add(shell, pupil, lid);
    this.iris.position.set(0, 2.9, 0);
    this.scene.add(this.iris);
  }

  /** The same shield as above the footer of the landing page: components/landing/passing.tsx. */
  private closing() {
    const outline = (part: number) => {
      const at = (x: number, y: number) => [x * part, -y * part] as const;
      const shape = new THREE.Shape();
      shape.moveTo(...at(0, -40));
      shape.bezierCurveTo(...at(11, -31), ...at(22, -27), ...at(34, -26));
      shape.lineTo(...at(34, 0));
      shape.bezierCurveTo(...at(34, 20), ...at(20, 34), ...at(0, 43));
      shape.bezierCurveTo(...at(-20, 34), ...at(-34, 20), ...at(-34, 0));
      shape.lineTo(...at(-34, -26));
      shape.bezierCurveTo(...at(-22, -27), ...at(-11, -31), ...at(0, -40));
      return shape;
    };
    const rim = outline(SHIELD);
    rim.holes.push(new THREE.Path(outline(SHIELD * 0.92).getPoints(16)));
    this.shield.add(new THREE.Mesh(new THREE.ShapeGeometry(outline(SHIELD * 0.96), 16), this.pane), new THREE.Mesh(new THREE.ShapeGeometry(rim, 16), this.edge));
    for (const side of [-1, 1]) {
      const bar = new THREE.Mesh(new THREE.BoxGeometry(1.05, 0.13, 0.05), this.edge);
      bar.rotation.z = (side * Math.PI) / 4;
      this.cross.add(bar);
    }
    this.cross.position.y = -0.05;
    this.shield.add(this.cross);
    this.shield.position.y = 1.42;
    this.shield.rotation.y = Math.PI / 2;
    this.shield.visible = false;
    this.scene.add(this.shield);
  }

  private lane(points: THREE.Vector3[]) {
    const tube = new THREE.Mesh(
      new THREE.TubeGeometry(new THREE.CatmullRomCurve3(points), 40, 0.018, 5),
      new THREE.MeshBasicMaterial({ color: this.tint.accent, transparent: true, opacity: this.options.light ? 0.6 : 0.3 }),
    );
    this.scene.add(tube);
  }

  private ring(at: THREE.Vector3, radius: number) {
    const material = new THREE.MeshBasicMaterial({ color: this.tint.accent, transparent: true, opacity: 0.5, side: THREE.DoubleSide, depthWrite: false });
    const mesh = new THREE.Mesh(new THREE.RingGeometry(radius, radius + 0.05, 48), material);
    mesh.rotation.x = -Math.PI / 2;
    mesh.position.set(at.x, 0.015, at.z);
    this.scene.add(mesh);
    return material;
  }

  private robot(n: number): Robot {
    const at = this.spot(n, -1);
    const shell = this.solid({ color: this.options.colours.shell, roughness: 0.34, metalness: 0.25 });
    const dark = this.solid({ color: this.options.colours.dark, roughness: 0.4, metalness: 0.6 });
    const glass = this.solid({ color: this.options.colours.glass, roughness: 0.08, metalness: 0.4 });
    const eye = this.light(this.tint.lit, 2);
    const add = (parent: THREE.Object3D, geometry: THREE.BufferGeometry, material: THREE.Material, x = 0, y = 0, z = 0) => {
      const mesh = new THREE.Mesh(geometry, material);
      mesh.position.set(x, y, z);
      mesh.castShadow = !(material instanceof THREE.MeshBasicMaterial);
      parent.add(mesh);
      return mesh;
    };

    const root = new THREE.Group();
    root.position.copy(at);
    // Towards the gate, and a little towards who looks on.
    // Half towards the gate and half towards the camera, the short way round.
    const away = Math.atan2(-at.x, -at.z) - AZIMUTH;
    root.rotation.y = AZIMUTH + Math.atan2(Math.sin(away), Math.cos(away)) * 0.55;
    const body = new THREE.Group();
    add(body, new RoundedBoxGeometry(0.86, 0.9, 0.6, 5, 0.2), shell, 0, 1.12, 0);
    add(body, new RoundedBoxGeometry(0.5, 0.3, 0.06, 3, 0.03), dark, 0, 1.2, 0.3);
    add(body, new THREE.BoxGeometry(0.26, 0.035, 0.02), eye, 0, 1.2, 0.34);
    add(body, new THREE.CylinderGeometry(0.2, 0.3, 0.26, 24), dark, 0, 0.58, 0);
    add(body, new THREE.CylinderGeometry(0.13, 0.13, 0.16, 16), dark, 0, 1.63, 0);
    const head = new THREE.Group();
    head.position.y = 2.02;
    // Small differences, so that a crowd does not look like copies.
    const wide = 0.86 + (n % 3) * 0.07;
    add(head, new RoundedBoxGeometry(wide, 0.66, 0.66, 5, n % 2 ? 0.28 : 0.2), shell);
    add(head, new RoundedBoxGeometry(wide * 0.82, 0.4, 0.1, 4, 0.05), glass, 0, 0, 0.31);
    const eyes = [-1, 1].map((side) => {
      const mesh = add(head, new THREE.CapsuleGeometry(0.045, 0.09, 4, 12), eye, side * 0.16, 0.01, 0.365);
      add(head, new THREE.CylinderGeometry(0.12, 0.12, 0.08, 20), dark, side * (wide / 2 + 0.03), 0, 0).rotation.z = Math.PI / 2;
      return mesh;
    });
    if (n % 3 !== 1) {
      add(head, new THREE.CylinderGeometry(0.014, 0.014, 0.26, 8), dark, 0.2, 0.44, 0);
      add(head, new THREE.SphereGeometry(0.045, 12, 8), eye, 0.2, 0.58, 0);
    }
    body.add(head);
    const arms = [-1, 1].map((side) => {
      const arm = new THREE.Group();
      arm.position.set(side * 0.54, 1.38, 0);
      add(arm, new THREE.SphereGeometry(0.15, 16, 12), dark);
      add(arm, new THREE.CapsuleGeometry(0.085, 0.3, 4, 12), shell, 0, -0.17, 0.16).rotation.x = -0.75;
      add(arm, new THREE.CapsuleGeometry(0.075, 0.26, 4, 12), shell, -side * 0.04, -0.3, 0.48).rotation.x = -1.5;
      add(arm, new THREE.SphereGeometry(0.095, 12, 10), dark, -side * 0.06, -0.31, 0.7);
      body.add(arm);
      return arm;
    });
    root.add(body);

    // The desk with a keyboard, and a screen of light beside it.
    add(root, new RoundedBoxGeometry(2, 0.07, 0.8, 2, 0.03), dark, 0, 0.92, 0.86).receiveShadow = true;
    for (const side of [-1, 1]) add(root, new THREE.BoxGeometry(0.06, 0.9, 0.6), dark, side * 0.92, 0.45, 0.86);
    const screen = new THREE.MeshBasicMaterial({ map: this.writing(n), transparent: true, opacity: 0.75, side: THREE.DoubleSide, depthWrite: false, toneMapped: false });
    add(root, new THREE.PlaneGeometry(0.62, 0.1), new THREE.MeshBasicMaterial({ color: this.tint.accent, transparent: true, opacity: 0.35 }), 0, 0.962, 0.74).rotation.x = -Math.PI / 2;
    const pane = add(root, new THREE.PlaneGeometry(0.95, 0.62), screen, 0.95, 1.38, 0.95);
    pane.rotation.y = -0.65;
    this.scene.add(root);
    this.lane([at.clone().multiplyScalar(1 - 1.5 / at.length()).setY(0.03), new THREE.Vector3(-3.4, 0.03, at.z * 0.4), new THREE.Vector3(-1.4, 0.03, 0)]);
    return { root, body, head, arms, eyes, eye, screen, ring: this.ring(at, 1.25), worked: -10, answered: -10, outcome: "allow" };
  }

  /** Lines as in an editor. Not text: what agents write may be secret. */
  private writing(seed: number) {
    const canvas = document.createElement("canvas");
    canvas.width = 256;
    canvas.height = 160;
    const context = canvas.getContext("2d");
    if (context) {
      context.fillStyle = this.options.light ? this.options.colours.accent : this.options.colours.lit;
      context.globalAlpha = 0.16;
      context.fillRect(0, 0, 256, 160);
      for (let row = 0; row < 9; row++) {
        context.globalAlpha = row === 3 ? 1 : 0.6;
        context.fillRect(18 + ((row * 7 + seed) % 3) * 16, 16 + row * 15, 50 + ((row * 53 + seed * 31) % 130), 5);
      }
    }
    const texture = new THREE.CanvasTexture(canvas);
    texture.colorSpace = THREE.SRGBColorSpace;
    return texture;
  }

  private target(kind: "server" | "repo", n: number): Target {
    const at = this.spot(n, 1);
    const metal = this.solid({ color: this.options.colours.metal, roughness: 0.35, metalness: 0.75 });
    const group = new THREE.Group();
    group.position.copy(at);
    group.rotation.y = AZIMUTH - 0.4;
    const lights: THREE.MeshBasicMaterial[] = [];
    const box = (w: number, h: number, d: number, y: number, z = 0) => {
      const mesh = new THREE.Mesh(new RoundedBoxGeometry(w, h, d, 3, 0.04), metal);
      mesh.position.set(0, y, z);
      mesh.castShadow = mesh.receiveShadow = true;
      group.add(mesh);
    };
    const dot = (w: number, x: number, y: number, z: number) => {
      const material = this.light(this.tint.lit, 0.8);
      const mesh = new THREE.Mesh(new THREE.BoxGeometry(w, 0.05, 0.02), material);
      mesh.position.set(x, y, z);
      group.add(mesh);
      lights.push(material);
    };
    if (kind === "server") {
      box(1.3, 0.12, 1.2, 0.06);
      for (let unit = 0; unit < 5; unit++) {
        const y = 0.34 + unit * 0.4;
        box(1.15, 0.34, 1, y);
        dot(0.42, -0.24, y, 0.51);
        dot(0.06, 0.28, y, 0.51);
        dot(0.06, 0.4, y, 0.51);
      }
    } else {
      // A stack of pages, the front one with lines of code.
      box(1.5, 0.12, 1.2, 0.06);
      for (let page = 0; page < 3; page++) box(1.35, 1.7, 0.07, 1.05, -0.35 + page * 0.3);
      for (let row = 0; row < 7; row++) dot(0.3 + ((row * 37) % 60) / 100, -0.2 + (row % 3) * 0.08, 1.62 - row * 0.18, 0.3);
    }
    this.scene.add(group);
    this.lane([new THREE.Vector3(1.4, 0.03, 0), new THREE.Vector3(3.4, 0.03, at.z * 0.4), at.clone().multiplyScalar(1 - 1.2 / at.length()).setY(0.03)]);
    return { at, lights, ring: this.ring(at, 1.15), hit: -10, outcome: "allow" };
  }

  /** Something passes, or tries to. */
  send(call: Passing) {
    const robot = this.robots[call.from];
    if (!robot || !this.targets[call.to] || this.packets.length > 40) return;
    robot.worked = this.time;
    const material = this.light(this.tint.accent, 2.4);
    const mesh = new THREE.Mesh(new THREE.OctahedronGeometry(0.17), material);
    mesh.visible = false;
    const places = new THREE.BufferGeometry();
    places.setAttribute("position", new THREE.BufferAttribute(new Float32Array(TRAIL * 3), 3));
    const trail = new THREE.Points(places, new THREE.PointsMaterial({ color: this.tint.accent, size: 0.13, transparent: true, opacity: 0.55, depthWrite: false, blending: this.blending }));
    trail.frustumCulled = false;
    trail.visible = false;
    this.scene.add(mesh, trail);
    this.packets.push({ ...call, start: this.time, mesh, trail, material });
  }

  private way(packet: Packet, age: number, into: THREE.Vector3): boolean {
    const robot = this.robots[packet.from] as Robot;
    const target = this.targets[packet.to] as Target;
    const bend = (a: THREE.Vector3, b: THREE.Vector3, c: THREE.Vector3, t: number) => {
      const u = 1 - t;
      into.set(0, 0, 0).addScaledVector(a, u * u).addScaledVector(b, 2 * u * t).addScaledVector(c, t * t);
    };
    // What is refused stays in front of the shield.
    const gate = new THREE.Vector3(packet.outcome === "block" ? -0.35 : 0, 1.35, 0);
    if (age < 0) return false;
    if (age <= TO_GATE + AT_GATE) {
      const from = robot.root.position.clone();
      from.multiplyScalar(1 - 1.3 / from.length()).setY(1.25);
      bend(from, new THREE.Vector3(-3.2, 1.9, from.z * 0.4), gate, ease(clamp(age / TO_GATE)));
      return true;
    }
    if (packet.outcome === "block") return false;
    const part = (age - TO_GATE - AT_GATE) / TO_TARGET;
    if (part > 1) return false;
    bend(gate, new THREE.Vector3(3.2, 2, target.at.z * 0.4), target.at.clone().setY(1.3), ease(part));
    return true;
  }

  private step(delta: number) {
    this.time += delta;
    const now = this.time;
    const place = new THREE.Vector3();
    let nearest: THREE.Vector3 | null = null;
    let scanning = 0;
    let raised = 0;

    for (const packet of [...this.packets]) {
      const age = now - packet.start - TYPING;
      const seen = this.way(packet, age, packet.mesh.position);
      packet.mesh.visible = packet.trail.visible = seen;
      packet.mesh.rotation.set(now * 3, now * 4, 0);
      if (seen) {
        const passed = age > TO_GATE + AT_GATE;
        if (passed) packet.material.color.copy(this.tint[packet.outcome]).multiplyScalar(this.strength(2.2));
        (packet.trail.material as THREE.PointsMaterial).color.copy(passed ? this.tint[packet.outcome] : this.tint.accent);
        const points = packet.trail.geometry.getAttribute("position") as THREE.BufferAttribute;
        for (let n = 0; n < TRAIL; n++) {
          this.way(packet, Math.max(age - n * 0.028, 0), place);
          points.setXYZ(n, place.x, place.y, place.z);
        }
        points.needsUpdate = true;
        if (!passed) nearest = packet.mesh.position;
        if (age > TO_GATE - 0.1 && !passed) scanning = clamp((age - TO_GATE + 0.1) / (AT_GATE + 0.1));
      }
      const judged = TO_GATE + AT_GATE;
      // It closes just before what it refuses is there.
      if (packet.outcome === "block" && age < judged) raised = Math.max(raised, clamp((age - TO_GATE + 0.2) / 0.3));
      if (age - delta < judged && age >= judged) {
        this.hit = now;
        this.hitOutcome = packet.outcome;
        const robot = this.robots[packet.from] as Robot;
        robot.answered = now;
        robot.outcome = packet.outcome;
      }
      const target = this.targets[packet.to] as Target;
      if (packet.outcome !== "block" && age - delta < judged + TO_TARGET && age >= judged + TO_TARGET) {
        target.hit = now;
        target.outcome = packet.outcome;
      }
      if (age > judged + TO_TARGET + AFTER) {
        this.scene.remove(packet.mesh, packet.trail);
        packet.mesh.geometry.dispose();
        packet.material.dispose();
        packet.trail.geometry.dispose();
        (packet.trail.material as THREE.Material).dispose();
        this.packets.splice(this.packets.indexOf(packet), 1);
      }
    }

    // The gate and its eye.
    const since = now - this.hit;
    const left = clamp(1 - since / AFTER);
    const stopped = this.hitOutcome === "block";
    const colour = this.tint.lit.clone().lerp(this.tint[this.hitOutcome], left);
    const power = this.strength(1.05 + left * 0.8 + Math.sin(now * 1.4) * 0.1);
    this.frame.color.copy(colour).multiplyScalar(power);
    this.base.color.copy(this.tint.accent).lerp(this.tint[this.hitOutcome], left).multiplyScalar(power);
    this.irisLight.color.copy(colour).multiplyScalar(this.strength(1.35 + left * 0.6));
    this.glow.color.copy(colour);
    this.glow.intensity = this.options.light ? 4 + left * 20 : 22 + left * 60;
    this.scan.material.opacity = scanning > 0 && scanning < 1 ? 0.95 : 0;
    this.scan.position.y = 3.2 - scanning * 3;
    const refused = stopped ? left : 0;
    // Takes the hit with a jolt, holds, and opens again.
    const holds = Math.max(raised, clamp(refused * 3));
    this.shield.visible = holds > 0;
    this.shield.scale.setScalar(Math.max(refused > 0 ? 0.85 + clamp(refused * 3) * 0.15 + clamp(1 - since / 0.25) * 0.16 : 0.4 + raised * 0.6, 0.001));
    this.cross.visible = refused > 0;
    this.edge.color.copy(refused > 0 ? this.tint.block : this.tint.lit).multiplyScalar(this.strength(1.6));
    this.edge.opacity = holds;
    this.pane.color.copy(refused > 0 ? this.tint.block : this.tint.accent);
    this.pane.opacity = holds * (refused > 0 ? 0.34 : 0.2);
    this.shards.visible = stopped && left > 0;
    if (this.shards.visible) {
      const matrix = new THREE.Matrix4();
      const spin = new THREE.Quaternion();
      for (let n = 0; n < SHARDS; n++) {
        const angle = n * 2.4;
        const speed = 1.6 + ((n * 7) % 5) * 0.5;
        place.set(-0.3 - Math.abs(Math.cos(angle)) * speed * since, 1.35 + Math.sin(angle) * speed * since + since - 3.4 * since * since, Math.sin(angle * 1.7) * speed * since * 0.8);
        place.y = Math.max(place.y, 0.06);
        spin.setFromEuler(new THREE.Euler(since * 6 + n, since * 4, n));
        this.shards.setMatrixAt(n, matrix.compose(place, spin, new THREE.Vector3().setScalar(Math.max(left, 0.001))));
      }
      this.shards.instanceMatrix.needsUpdate = true;
    }
    const watched = nearest ?? place.set(-5 + Math.sin(now * 0.35) * 2, 1.2, Math.sin(now * 0.5) * 4);
    const facing = Math.atan2(watched.x - this.iris.position.x, watched.z - this.iris.position.z);
    this.iris.rotation.y += (facing - this.iris.rotation.y) * clamp(delta * 5);
    this.iris.rotation.x += (Math.atan2(this.iris.position.y - watched.y, 5) - this.iris.rotation.x) * clamp(delta * 5);
    this.iris.position.y = 2.72 + Math.sin(now * 1.1) * 0.06;

    this.robots.forEach((robot, n) => this.act(robot, n, now));
    for (const target of this.targets) {
      const lit = clamp(1 - (now - target.hit) / AFTER);
      target.lights.forEach((light, n) => {
        const flicker = 0.35 + 0.45 * Math.abs(Math.sin(now * (0.6 + (n % 5) * 0.23) + n * 1.9));
        light.color.copy(this.tint.lit).lerp(this.tint[target.outcome], lit).multiplyScalar(this.strength(flicker + lit * 2.2));
      });
      target.ring.color.copy(this.tint.accent).lerp(this.tint[target.outcome], lit);
      target.ring.opacity = 0.35 + lit * 0.65;
    }
    this.look(delta);
  }

  private act(robot: Robot, n: number, now: number) {
    const working = clamp(1 - (now - robot.worked - TYPING) / 0.5) * (now >= robot.worked ? 1 : 0);
    const since = now - robot.answered;
    const left = clamp(1 - since / AFTER);
    const refused = robot.outcome === "block";
    robot.body.position.y = Math.sin(now * 1.3 + n * 1.7) * 0.035;
    robot.body.rotation.x = 0.05 + working * 0.08 - (refused ? left * 0.1 : 0);
    robot.arms.forEach((arm, side) => {
      const typing = Math.sin(now * (5 + working * 17) + side * 2.4 + n) * (0.05 + working * 0.13);
      arm.rotation.x = typing + (refused ? -Math.sin(clamp(left) * Math.PI) * 0.8 : 0);
    });
    // Shakes its head when refused, nods when let through, and otherwise looks around a little.
    const shake = refused ? Math.sin(since * 15) * 0.36 * left : 0;
    const nod = !refused ? Math.sin(since * 9) * 0.14 * left : 0;
    robot.head.rotation.set(0.06 + nod + working * 0.12, shake + Math.sin(now * 0.45 + n * 2.1) * 0.22 * (1 - working), refused ? left * 0.08 : 0);
    const blink = (now * 0.31 + n * 0.37) % 1 > 0.965 ? 0.1 : 1;
    robot.eyes.forEach((eye) => eye.scale.set(1, blink * (refused ? 1 - left * 0.45 : 1), 1));
    robot.eye.color.copy(this.tint.lit).lerp(this.tint[robot.outcome], left).multiplyScalar(this.strength(1.9 + working * 0.8));
    robot.screen.opacity = 0.5 + working * 0.5 + Math.sin(now * 2 + n) * 0.05;
    robot.ring.color.copy(this.tint.accent).lerp(this.tint[robot.outcome], left);
    robot.ring.opacity = 0.3 + Math.max(working, left) * 0.7;
  }

  private look(delta: number) {
    this.turn += (this.turnTo - this.turn) * clamp(delta * 4);
    const angle = AZIMUTH + this.turn + (this.options.still ? 0 : Math.sin(this.time * 0.16) * 0.05);
    const aspect = this.size.x / this.size.y;
    // Wide enough for both ends, and high enough for the gate.
    const across = 2 * Math.atan(Math.tan(THREE.MathUtils.degToRad(15)) * aspect);
    const seats = Array.from({ length: Math.max(this.options.agents, this.options.targets.length) }, (_, n) => this.seat(n));
    const far = Math.max(18, ...seats.map((seat) => (seat.across + 2.1) / Math.tan(across / 2) + seat.depth * Math.cos(this.height)));
    this.camera.position.set(Math.sin(angle) * Math.cos(this.height) * far, Math.sin(this.height) * far, Math.cos(angle) * Math.cos(this.height) * far);
    this.camera.lookAt(0, 1.25, 0);
    const fog = this.scene.fog as THREE.Fog;
    [fog.near, fog.far] = [far + 5, far + 34];
  }

  private draw() {
    if (this.plain) {
      const from = performance.now();
      this.renderer.render(this.scene, this.camera);
      // Reading from the picture waits until it is there.
      const gl = this.renderer.getContext();
      gl.readPixels(0, 0, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, new Uint8Array(4));
      this.took = performance.now() - from;
    } else this.composer.render();
    const at = new THREE.Vector3();
    const ends = [
      ...this.robots.map((one) => [one.root.position, 2.75] as const),
      ...this.targets.map((one) => [one.at, 2.6] as const),
    ];
    ends.forEach(([position, up], index) => {
      at.copy(position).setY(up).project(this.camera);
      this.options.place(index, ((at.x + 1) / 2) * this.size.x, ((1 - at.y) / 2) * this.size.y);
    });
  }

  resize(width: number, height: number) {
    if (width < 2 || height < 2) return;
    this.size.set(width, height);
    const ratio = this.plain ? 1 : Math.min(devicePixelRatio, 1.75);
    this.renderer.setPixelRatio(ratio);
    this.renderer.setSize(width, height, false);
    this.composer.setPixelRatio(ratio);
    this.composer.setSize(width, height);
    this.camera.aspect = width / height;
    this.camera.updateProjectionMatrix();
    this.step(0);
    this.draw();
  }

  /** Turns the view, from -1 to 1. */
  aim(part: number) {
    this.turnTo = Math.min(Math.max(part, -1), 1) * 0.42;
  }

  start() {
    if (this.running || this.options.still) return;
    this.running = true;
    this.last = performance.now();
    const loop = (now: number) => {
      this.request = requestAnimationFrame(loop);
      if (this.plain && now - this.last < Math.max(PLAIN_MS, this.took * PLAIN_REST)) return;
      // After a pause, go on from where it was.
      this.step(Math.min((now - this.last) / 1000, this.plain ? 0.5 : 0.05));
      this.last = now;
      this.draw();
    };
    this.request = requestAnimationFrame(loop);
  }

  stop() {
    this.running = false;
    cancelAnimationFrame(this.request);
  }

  dispose() {
    this.stop();
    this.scene.traverse((one) => {
      if (!(one instanceof THREE.Mesh || one instanceof THREE.Points || one instanceof THREE.LineSegments)) return;
      one.geometry.dispose();
      for (const material of [one.material].flat() as THREE.Material[]) {
        (material as THREE.MeshBasicMaterial).map?.dispose();
        material.dispose();
      }
    });
    this.scene.environment?.dispose();
    this.bloom.dispose();
    this.composer.dispose();
    this.renderer.dispose();
  }
}
