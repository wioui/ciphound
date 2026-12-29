//! The mascot: an orange whippet with a purple scarf, drawn pixel by pixel.
//!
//! It shows in the help and when there is nothing to change. Never next to bad news.

pub const WIDTH: usize = 22;

/// One letter for each pixel, "." for nothing.
const PIXELS: [&str; 18] = [
    "......................",
    ".YY.........FF........",
    ".YY........FFFOOO.....",
    "...........FFOOOOO....",
    "............OOOWBOO...",
    "............OOOBBOOOOB",
    "............OOROOWWWW.",
    ".............OOOWWRR..",
    "...........PPPPPP.R...",
    "..........PPPPPP......",
    "....OOOOOOOOOWW.......",
    "...OOOOOOOOOOWWW......",
    "F.OOOOOOOOOOOWWW......",
    "O.O.OOO....OOWW.......",
    ".O..O.O.....O.O.......",
    "....O.O.....O.O.......",
    "....W.W.....W.W.......",
    "GGGGGGGGGGGGGGGGGGGGGG",
];

/// Soft colours that stay readable on a dark and on a light background.
fn colour(letter: char) -> &'static str {
    match letter {
        'O' => "245;146;74",  // body
        'F' => "170;130;92",  // ear, tip of the tail
        'W' => "252;252;250", // chest, muzzle, feet, light in the eye
        'B' => "40;44;62",    // eye, nose
        'R' => "242;117;128", // cheek, tongue
        'P' => "150;110;210", // scarf
        'Y' => "250;206;98",  // sun
        _ => "76;187;122",    // grass
    }
}

/// Nine lines of 22 cells: each cell shows two pixels, one above the other.
pub fn to_terminal() -> Vec<String> {
    let cell = |(top, bottom)| match (top, bottom) {
        ('.', '.') => " ".to_owned(),
        ('.', _) => format!("\x1b[38;2;{}m▄\x1b[0m", colour(bottom)),
        (_, '.') => format!("\x1b[38;2;{}m▀\x1b[0m", colour(top)),
        _ => format!("\x1b[38;2;{};48;2;{}m▀\x1b[0m", colour(top), colour(bottom)),
    };
    let pairs = PIXELS.as_chunks::<2>().0.iter();
    pairs
        .map(|[top, bottom]| top.chars().zip(bottom.chars()).map(cell).collect())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_has_nine_lines_of_22_cells() {
        for row in PIXELS {
            assert_eq!(row.len(), WIDTH);
            assert!(row.chars().all(|letter| ".OFWBRPYG".contains(letter)));
        }
        let lines = to_terminal();
        assert_eq!(lines.len(), 9);
        for line in lines {
            // What is not a colour is a cell.
            let cells = line.split('\x1b').map(|part| match part.split_once('m') {
                Some((_, rest)) => rest.chars().count(),
                None => part.chars().count(),
            });
            assert_eq!(cells.sum::<usize>(), WIDTH);
        }
    }
}
