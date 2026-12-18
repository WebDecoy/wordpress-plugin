<?php
/**
 * A small QR code encoder: byte mode, error correction level M, versions 1-15.
 *
 * Used to show the two-factor setup code on the profile page. It runs locally
 * so the secret is never sent to a QR service.
 *
 * @package WebDecoy
 */

if (!defined('ABSPATH')) {
    exit;
}

class WebDecoy_QR
{
    /** Per version (1-15), level M: [ecc codewords per block, [[blocks, data codewords per block], ...]]. */
    private const BLOCKS = [
        1 => [10, [[1, 16]]],
        2 => [16, [[1, 28]]],
        3 => [26, [[1, 44]]],
        4 => [18, [[2, 32]]],
        5 => [24, [[2, 43]]],
        6 => [16, [[4, 27]]],
        7 => [18, [[4, 31]]],
        8 => [22, [[2, 38], [2, 39]]],
        9 => [22, [[3, 36], [2, 37]]],
        10 => [26, [[4, 43], [1, 44]]],
        11 => [30, [[1, 50], [4, 51]]],
        12 => [22, [[6, 36], [2, 37]]],
        13 => [22, [[8, 37], [1, 38]]],
        14 => [24, [[4, 40], [5, 41]]],
        15 => [24, [[5, 41], [5, 42]]],
    ];

    private const ALIGNMENT = [
        1 => [], 2 => [6, 18], 3 => [6, 22], 4 => [6, 26], 5 => [6, 30], 6 => [6, 34],
        7 => [6, 22, 38], 8 => [6, 24, 42], 9 => [6, 26, 46], 10 => [6, 28, 50],
        11 => [6, 30, 54], 12 => [6, 32, 58], 13 => [6, 34, 62],
        14 => [6, 26, 46, 66], 15 => [6, 26, 48, 70],
    ];

    /** @var int[] */
    private static $exp = [];
    /** @var int[] */
    private static $log = [];

    /**
     * The QR code as an SVG image, or '' when the text is too long.
     */
    public static function svg(string $text, int $module = 4): string
    {
        $m = self::matrix($text);
        if ($m === []) {
            return '';
        }
        $n = count($m);
        $quiet = 4;
        $size = ($n + 2 * $quiet) * $module;
        $path = '';
        for ($y = 0; $y < $n; $y++) {
            for ($x = 0; $x < $n; $x++) {
                if ($m[$y][$x]) {
                    $path .= 'M' . (($x + $quiet) * $module) . ' ' . (($y + $quiet) * $module) . 'h' . $module . 'v' . $module . 'h-' . $module . 'z';
                }
            }
        }
        return '<svg xmlns="http://www.w3.org/2000/svg" width="' . $size . '" height="' . $size . '" viewBox="0 0 ' . $size . ' ' . $size . '" role="img" aria-label="QR code">'
            . '<rect width="100%" height="100%" fill="#fff"/><path fill="#000" d="' . $path . '"/></svg>';
    }

    /**
     * The module grid (true = dark), or [] when the text does not fit.
     *
     * @return array<int, array<int, bool>>
     */
    public static function matrix(string $text): array
    {
        $len = strlen($text);
        $version = 0;
        foreach (self::BLOCKS as $v => $spec) {
            $capacity = self::data_codewords($v) * 8 - 4 - ($v < 10 ? 8 : 16);
            if ($len * 8 <= $capacity) {
                $version = $v;
                break;
            }
        }
        if ($version === 0) {
            return [];
        }

        $codewords = self::add_ecc(self::encode_data($text, $version), $version);
        $n = 17 + 4 * $version;
        $grid = array_fill(0, $n, array_fill(0, $n, false));
        $fixed = array_fill(0, $n, array_fill(0, $n, false));
        self::draw_function_patterns($grid, $fixed, $version);
        self::place_data($grid, $fixed, $codewords);

        $best = null;
        $best_penalty = PHP_INT_MAX;
        for ($mask = 0; $mask < 8; $mask++) {
            $candidate = self::apply_mask($grid, $fixed, $mask);
            self::draw_format($candidate, $mask);
            $penalty = self::penalty($candidate);
            if ($penalty < $best_penalty) {
                $best_penalty = $penalty;
                $best = $candidate;
            }
        }
        return $best;
    }

    private static function data_codewords(int $version): int
    {
        $total = 0;
        foreach (self::BLOCKS[$version][1] as [$count, $size]) {
            $total += $count * $size;
        }
        return $total;
    }

    /** @return int[] */
    private static function encode_data(string $text, int $version): array
    {
        $bits = [];
        $push = static function (int $value, int $length) use (&$bits): void {
            for ($i = $length - 1; $i >= 0; $i--) {
                $bits[] = ($value >> $i) & 1;
            }
        };
        $push(0b0100, 4);
        $push(strlen($text), $version < 10 ? 8 : 16);
        foreach (str_split($text) as $ch) {
            $push(ord($ch), 8);
        }
        $capacity = self::data_codewords($version) * 8;
        $push(0, min(4, $capacity - count($bits)));
        while (count($bits) % 8 !== 0) {
            $bits[] = 0;
        }
        $bytes = [];
        foreach (array_chunk($bits, 8) as $chunk) {
            $bytes[] = (int) bindec(implode('', $chunk));
        }
        for ($pad = 0xEC; count($bytes) < self::data_codewords($version); $pad ^= 0xEC ^ 0x11) {
            $bytes[] = $pad;
        }
        return $bytes;
    }

    /**
     * Split into blocks, add Reed-Solomon codewords, interleave.
     *
     * @param int[] $data
     * @return int[]
     */
    private static function add_ecc(array $data, int $version): array
    {
        [$ecc_len, $groups] = self::BLOCKS[$version];
        $generator = self::rs_generator($ecc_len);
        $blocks = [];
        $eccs = [];
        $offset = 0;
        foreach ($groups as [$count, $size]) {
            for ($i = 0; $i < $count; $i++) {
                $block = array_slice($data, $offset, $size);
                $offset += $size;
                $blocks[] = $block;
                $eccs[] = self::rs_remainder($block, $generator);
            }
        }
        $out = [];
        $longest = max(array_map('count', $blocks));
        for ($i = 0; $i < $longest; $i++) {
            foreach ($blocks as $block) {
                if ($i < count($block)) {
                    $out[] = $block[$i];
                }
            }
        }
        for ($i = 0; $i < $ecc_len; $i++) {
            foreach ($eccs as $ecc) {
                $out[] = $ecc[$i];
            }
        }
        return $out;
    }

    private static function gf_init(): void
    {
        if (self::$exp !== []) {
            return;
        }
        $x = 1;
        for ($i = 0; $i < 255; $i++) {
            self::$exp[$i] = $x;
            self::$log[$x] = $i;
            $x <<= 1;
            if ($x & 0x100) {
                $x ^= 0x11D;
            }
        }
        for ($i = 255; $i < 512; $i++) {
            self::$exp[$i] = self::$exp[$i - 255];
        }
    }

    private static function gf_mul(int $a, int $b): int
    {
        if ($a === 0 || $b === 0) {
            return 0;
        }
        return self::$exp[self::$log[$a] + self::$log[$b]];
    }

    /** @return int[] Coefficients, highest degree first, leading 1 dropped. */
    private static function rs_generator(int $degree): array
    {
        self::gf_init();
        $poly = [1];
        for ($i = 0; $i < $degree; $i++) {
            $next = array_fill(0, count($poly) + 1, 0);
            foreach ($poly as $j => $coef) {
                $next[$j] ^= $coef;
                $next[$j + 1] ^= self::gf_mul($coef, self::$exp[$i]);
            }
            $poly = $next;
        }
        return array_slice($poly, 1);
    }

    /**
     * @param int[] $data
     * @param int[] $generator
     * @return int[]
     */
    private static function rs_remainder(array $data, array $generator): array
    {
        $rem = array_fill(0, count($generator), 0);
        foreach ($data as $byte) {
            $factor = $byte ^ array_shift($rem);
            $rem[] = 0;
            foreach ($generator as $i => $coef) {
                $rem[$i] ^= self::gf_mul($coef, $factor);
            }
        }
        return $rem;
    }

    /**
     * @param array<int, array<int, bool>> $grid
     * @param array<int, array<int, bool>> $fixed
     */
    private static function set(array &$grid, array &$fixed, int $x, int $y, bool $dark): void
    {
        $grid[$y][$x] = $dark;
        $fixed[$y][$x] = true;
    }

    /**
     * @param array<int, array<int, bool>> $grid
     * @param array<int, array<int, bool>> $fixed
     */
    private static function draw_function_patterns(array &$grid, array &$fixed, int $version): void
    {
        $n = count($grid);
        for ($i = 0; $i < $n; $i++) {
            self::set($grid, $fixed, 6, $i, $i % 2 === 0);
            self::set($grid, $fixed, $i, 6, $i % 2 === 0);
        }
        foreach ([[3, 3], [$n - 4, 3], [3, $n - 4]] as [$cx, $cy]) {
            for ($dy = -4; $dy <= 4; $dy++) {
                for ($dx = -4; $dx <= 4; $dx++) {
                    $x = $cx + $dx;
                    $y = $cy + $dy;
                    if ($x < 0 || $y < 0 || $x >= $n || $y >= $n) {
                        continue;
                    }
                    $d = max(abs($dx), abs($dy));
                    self::set($grid, $fixed, $x, $y, $d !== 2 && $d !== 4);
                }
            }
        }
        $positions = self::ALIGNMENT[$version];
        $last = count($positions) - 1;
        foreach ($positions as $i => $cx) {
            foreach ($positions as $j => $cy) {
                if (($i === 0 && $j === 0) || ($i === 0 && $j === $last) || ($i === $last && $j === 0)) {
                    continue;
                }
                for ($dy = -2; $dy <= 2; $dy++) {
                    for ($dx = -2; $dx <= 2; $dx++) {
                        self::set($grid, $fixed, $cx + $dx, $cy + $dy, max(abs($dx), abs($dy)) !== 1);
                    }
                }
            }
        }
        // Reserve the format areas (written per mask) and the dark module.
        for ($i = 0; $i < 9; $i++) {
            $fixed[8][$i] = true;
            $fixed[$i][8] = true;
        }
        for ($i = 0; $i < 8; $i++) {
            $fixed[8][$n - 1 - $i] = true;
            $fixed[$n - 1 - $i][8] = true;
        }
        self::set($grid, $fixed, 8, $n - 8, true);

        if ($version >= 7) {
            $rem = $version;
            for ($i = 0; $i < 12; $i++) {
                $rem = ($rem << 1) ^ (($rem >> 11) * 0x1F25);
            }
            $bits = ($version << 12) | $rem;
            for ($i = 0; $i < 18; $i++) {
                $dark = (($bits >> $i) & 1) === 1;
                $a = $n - 11 + $i % 3;
                $b = intdiv($i, 3);
                self::set($grid, $fixed, $a, $b, $dark);
                self::set($grid, $fixed, $b, $a, $dark);
            }
        }
    }

    /**
     * @param array<int, array<int, bool>> $grid
     * @param array<int, array<int, bool>> $fixed
     * @param int[] $codewords
     */
    private static function place_data(array &$grid, array $fixed, array $codewords): void
    {
        $n = count($grid);
        $total = count($codewords) * 8;
        $i = 0;
        for ($right = $n - 1; $right >= 1; $right -= 2) {
            if ($right === 6) {
                $right = 5;
            }
            for ($vert = 0; $vert < $n; $vert++) {
                for ($j = 0; $j < 2; $j++) {
                    $x = $right - $j;
                    $upward = (($right + 1) & 2) === 0;
                    $y = $upward ? $n - 1 - $vert : $vert;
                    if ($fixed[$y][$x]) {
                        continue;
                    }
                    if ($i < $total) {
                        $grid[$y][$x] = (($codewords[$i >> 3] >> (7 - ($i & 7))) & 1) === 1;
                        $i++;
                    }
                }
            }
        }
    }

    /**
     * @param array<int, array<int, bool>> $grid
     * @param array<int, array<int, bool>> $fixed
     * @return array<int, array<int, bool>>
     */
    private static function apply_mask(array $grid, array $fixed, int $mask): array
    {
        $n = count($grid);
        for ($y = 0; $y < $n; $y++) {
            for ($x = 0; $x < $n; $x++) {
                if ($fixed[$y][$x]) {
                    continue;
                }
                switch ($mask) {
                    case 0: $flip = ($x + $y) % 2 === 0; break;
                    case 1: $flip = $y % 2 === 0; break;
                    case 2: $flip = $x % 3 === 0; break;
                    case 3: $flip = ($x + $y) % 3 === 0; break;
                    case 4: $flip = (intdiv($x, 3) + intdiv($y, 2)) % 2 === 0; break;
                    case 5: $flip = ($x * $y) % 2 + ($x * $y) % 3 === 0; break;
                    case 6: $flip = (($x * $y) % 2 + ($x * $y) % 3) % 2 === 0; break;
                    default: $flip = (($x + $y) % 2 + ($x * $y) % 3) % 2 === 0;
                }
                if ($flip) {
                    $grid[$y][$x] = !$grid[$y][$x];
                }
            }
        }
        return $grid;
    }

    /** @param array<int, array<int, bool>> $grid */
    private static function draw_format(array &$grid, int $mask): void
    {
        $n = count($grid);
        $data = $mask; // Level M is 00, so the 5 data bits are just the mask.
        $rem = $data;
        for ($i = 0; $i < 10; $i++) {
            $rem = ($rem << 1) ^ (($rem >> 9) * 0x537);
        }
        $bits = (($data << 10) | $rem) ^ 0x5412;
        $bit = static function (int $i) use ($bits): bool {
            return (($bits >> $i) & 1) === 1;
        };
        for ($i = 0; $i <= 5; $i++) {
            $grid[$i][8] = $bit($i);
        }
        $grid[7][8] = $bit(6);
        $grid[8][8] = $bit(7);
        $grid[8][7] = $bit(8);
        for ($i = 9; $i < 15; $i++) {
            $grid[8][14 - $i] = $bit($i);
        }
        for ($i = 0; $i < 8; $i++) {
            $grid[8][$n - 1 - $i] = $bit($i);
        }
        for ($i = 8; $i < 15; $i++) {
            $grid[$n - 15 + $i][8] = $bit($i);
        }
        $grid[$n - 8][8] = true;
    }

    /** @param array<int, array<int, bool>> $grid */
    private static function penalty(array $grid): int
    {
        $n = count($grid);
        $score = 0;
        $dark = 0;
        for ($pass = 0; $pass < 2; $pass++) {
            for ($a = 0; $a < $n; $a++) {
                $line = '';
                for ($b = 0; $b < $n; $b++) {
                    $line .= ($pass === 0 ? $grid[$a][$b] : $grid[$b][$a]) ? '1' : '0';
                }
                if ($pass === 0) {
                    $dark += substr_count($line, '1');
                }
                if (preg_match_all('/0{5,}|1{5,}/', $line, $runs)) {
                    foreach ($runs[0] as $run) {
                        $score += 3 + strlen($run) - 5;
                    }
                }
                $score += 40 * (preg_match_all('/(?=10111010000|00001011101)/', $line));
            }
        }
        for ($y = 0; $y < $n - 1; $y++) {
            for ($x = 0; $x < $n - 1; $x++) {
                $c = $grid[$y][$x];
                if ($c === $grid[$y][$x + 1] && $c === $grid[$y + 1][$x] && $c === $grid[$y + 1][$x + 1]) {
                    $score += 3;
                }
            }
        }
        $score += 10 * intdiv(abs($dark * 20 - $n * $n * 10), $n * $n);
        return $score;
    }
}
