// Draws the images of the website, one square for each letter:
//
//   node web/dev/draw.js && node web/dev/names.js
//
// The whippet is the one of the program, read from src/report/whippet.rs: change it there.

import { readFileSync, readdirSync, writeFileSync } from "node:fs";

const IMAGES = new URL("../public/img/", import.meta.url);

const COLOURS = {
  O: "#f5924a", // body
  F: "#aa825c", // ear, tip of the tail
  W: "#fcfcfa", // chest, muzzle, feet, light in the eye
  B: "#282c3e", // eye, nose
  R: "#f27580", // cheek, tongue
  P: "#966ed2", // scarf
  Y: "#face62", // sun
  U: "#34508f", // the flag of the United States
  S: "#c93a40",
  G: "#4cbb7a", // grass
  K: "#000", // a mask: the style sheet gives the colour
};

/** The rows of the whippet of the program, without its sun and its grass. */
export function whippet() {
  const source = readFileSync(new URL("../../src/report/whippet.rs", import.meta.url), "utf8");
  const pixels = source.match(/const PIXELS: \[&str; \d+\] = \[([^\]]+)\]/)[1];
  const rows = [...pixels.matchAll(/"([^"]+)"/g)].map(([, row]) => row.replace(/[YG]/g, "."));
  return rows.filter((row) => /[^.]/.test(row));
}

/** Puts a drawing on another one: "." lets see what is under it. */
function put(under, rows, right = 0, down = 0) {
  const all = under.map((row) => [...row]);
  rows.forEach((row, y) => {
    [...row].forEach((letter, x) => {
      if (letter !== "." && all[y + down]) all[y + down][x + right] = letter;
    });
  });
  return all.map((row) => row.join(""));
}

const empty = (width, height) => Array(height).fill(".".repeat(width));

/** The gallop, from the scarf down: his legs and his tail move, and his body stays. */
const GALLOP = [
  // In the air, stretched
  [
    "............................",
    "F..................OO.......",
    ".OO...............O.OOO.....",
    "...OOOOOO......OOWWOO.OOW...",
    "..OOOOO............OOO......",
    ".OOO.................OOW....",
    "WWO.........................",
    "............................",
  ],
  // The front feet land
  [
    "............................",
    "............................",
    "FOO.........................",
    "...OOOOOO......OOWWO........",
    "....OOOO........OO.OO.......",
    ".....OOOO.......OO..OO......",
    ".......OOWW.....OO...OW.....",
    "................WW..........",
  ],
  // In the air, gathered: the hind feet pass the front ones
  [
    "............................",
    "F...........................",
    ".OO.........................",
    "...O.OOOOO....OOOWW.........",
    "......OOOOO..OOO............",
    ".........OOOOOO.............",
    ".........WWO.OWW............",
    "............................",
  ],
  // The hind feet push
  [
    "............................",
    "..................OO........",
    "FO................OOOO......",
    "..OO.OOOO......OOWW.OOW.....",
    "....OOOO...........OO.......",
    "...OO.OOO............OW.....",
    "..OO....OO..................",
    "..WW....WW..................",
  ],
];

/** The frames of the gallop, one beside the other. He goes up when he is in the air. */
function run() {
  const still = whippet();
  const body = [...still.slice(0, 11), still[11].replace("F", ".")];
  const frames = GALLOP.map((legs, at) => {
    const up = at % 2 === 0 ? 0 : 1;
    return put(put(empty(28, 17), legs, 0, 8 + up), body, 3, up);
  });
  return frames[0].map((_, y) => frames.map((frame) => frame[y]).join(""));
}

/** His nose on the ground, while somebody types. */
function sniff() {
  const still = whippet();
  const body = still.map((row, y) => (y < 9 ? empty(22, 1)[0] : row));
  const head = still.slice(0, 7);
  const neck = ["....PPPPP", "...PPPPPP", "....PPPP."];
  return put(put(put(empty(26, 16), body), neck, 9, 8), head, 4, 9);
}

/** Rows of letters as an SVG: one path for each colour. */
export function svg(rows) {
  const paths = new Map();
  rows.forEach((row, y) => {
    for (const { 0: run, index: x } of row.matchAll(/([A-Z])\1*/g)) {
      const path = paths.get(run[0]) ?? "";
      paths.set(run[0], `${path}M${x} ${y}h${run.length}v1h-${run.length}z`);
    }
  });
  const drawn = [...paths].map(([letter, d]) => `<path fill="${COLOURS[letter]}" d="${d}"/>`);
  const box = `width="${rows[0].length}" height="${rows.length}"`;
  return (
    `<svg xmlns="http://www.w3.org/2000/svg" ${box} viewBox="0 0 ${rows[0].length} ` +
    `${rows.length}" shape-rendering="crispEdges">${drawn.join("")}</svg>\n`
  );
}

/** His head and his scarf, on the sun. The corners are cut, as everywhere on the website. */
function icon() {
  const head = whippet().slice(0, 9).map((row) => row.slice(9));
  const size = 16;
  const rows = Array.from({ length: size }, () => Array(size).fill("Y"));
  for (const [y, x] of [[0, 0], [0, size - 1], [size - 1, 0], [size - 1, size - 1]]) rows[y][x] = ".";
  head.forEach((row, y) => {
    [...row].forEach((letter, x) => {
      if (letter !== ".") rows[y + 4][x + 2] = letter;
    });
  });
  return rows.map((row) => row.join(""));
}

/** An edge that repeats: how many squares are full in each column, from the bottom. */
function edge(heights) {
  const top = Math.max(...heights);
  return Array.from({ length: top }, (_, y) =>
    Array.from(heights, (height) => (Number(height) >= top - y ? "K" : ".")).join(""),
  );
}

export const DRAWINGS = {
  "whippet.svg": whippet,
  "run.svg": run,
  "sniff.svg": sniff,
  "icon.svg": icon,
  // A low hedge, behind the track.
  "hedge.svg": () => edge("2344543234554321234556654322345543212345654323456543122343212334543123"),
  // Grass, blade by blade.
  "grass.svg": () => edge("1213121112131211111213112111312112111213121112111312111213121111"),
  // What stands on the track, at a date.
  "marker.svg": () => [
    "BPPPPP....",
    "BPPPPPPPP.",
    "BPPPPPPPPP",
    "BPPPPPPPP.",
    "BPPPPP....",
    "B.........",
    "B.........",
    "B.........",
  ],
  // The same, for a date of the United States.
  "states.svg": () => [
    "BUUUUUSSSSS",
    "BUWUWUWWWWW",
    "BUUUUUSSSSS",
    "BWWWWWWWWWW",
    "BSSSSSSSSSS",
    "B..........",
    "B..........",
    "B..........",
  ],
};

/** The file of a drawing: names.js puts a piece of its content in its name. */
export function fileOf(name) {
  const [base, end] = name.split(".");
  const files = readdirSync(IMAGES).filter((it) => it.startsWith(`${base}.`) && it.endsWith(end));
  return new URL(files[0] ?? name, IMAGES);
}

if (import.meta.main) {
  for (const [name, rows] of Object.entries(DRAWINGS)) writeFileSync(fileOf(name), svg(rows()));
}
