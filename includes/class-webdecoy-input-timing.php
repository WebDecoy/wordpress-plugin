<?php

/** Bounded descriptive input timing; never contributes to enforcement. */

if (!defined('ABSPATH')) {
    exit;
}
final class WebDecoy_Input_Timing
{
    private static function object($v): array
    {
        return is_array($v) ? $v : [];
    }

    private static function number($v): bool
    {
        return (is_int($v) || is_float($v)) && is_finite((float) $v);
    }

    private static function numbers(array $raw, array $limits): array
    {
        $out = [];
        foreach ($limits as $key => $max) {
            $n = $raw[$key] ?? null;
            if (self::number($n) && $n >= 0 && $n <= $max) {
                $out[$key] = $n;
            }
        }
        return $out;
    }

    /** Whether the input contains the timing envelope emitted by a supported client. */
    public static function has_summary($value): bool
    {
        return is_array($value)
            && is_array($value['behavioral'] ?? null)
            && is_array($value['behavioral']['inputForensics'] ?? null)
            && is_array($value['behavioral']['inputForensics']['keyTiming'] ?? null);
    }

    public static function normalize($value): array
    {
        $raw = self::object($value);
        $b = self::object($raw['behavioral'] ?? null);
        $forensics = self::object($b['inputForensics'] ?? null);
        $timing = self::object($forensics['keyTiming'] ?? null);
        $form = self::object($raw['formAnalysis'] ?? null);
        $out = self::numbers($b, ['totalPoints' => 1000000, 'touchEvents' => 200]);
        if (is_bool($b['pointerHasNonMouseType'] ?? null)) {
            $out['pointerHasNonMouseType'] = $b['pointerHasNonMouseType'];
        }
        $t = self::numbers($timing, ['version' => 1, 'keydowns' => 200]);
        foreach (['intervals', 'holds'] as $key) {
            $t[$key] = self::numbers(
                self::object($timing[$key] ?? null),
                ['samples' => 200, 'mean' => 2000, 'variance' => 4000000, 'min' => 2000, 'max' => 2000]
            );
        }
        $out['inputForensics'] = ['keyTiming' => $t];
        return [
            'behavioral' => $out,
            'formAnalysis' => [
                'typing' => self::numbers(
                    self::object($form['typing'] ?? null),
                    [
                        'inputEvents' => 201,
                        'pasteEvents' => 200,
                        'pasteInputs' => 200,
                        'inputsWithoutKeys' => 200,
                        'inputsWithoutInputType' => 200,
                    ]
                ),
            ],
        ];
    }

    private static function count($v, int $min, int $max): bool
    {
        return self::number($v) && floor($v) == $v && $v >= $min && $v <= $max;
    }

    private static function summary(array $s, int $max): bool
    {
        foreach (['samples', 'mean', 'variance', 'min', 'max'] as $key) {
            if (!self::number($s[$key] ?? null)) {
                return false;
            }
        }
        return self::count($s['samples'], 20, $max) && $s['min'] >= 20 && $s['max'] <= 2000 && $s['min'] < $s['max']
            && $s['mean'] > $s['min'] && $s['mean'] < $s['max'] && $s['variance'] > 0
            && $s['variance'] <= (($s['max'] - $s['min']) ** 2) / 4;
    }

    public static function observe($value): array
    {
        $s = self::normalize($value);
        $b = $s['behavioral'];
        $t = $b['inputForensics']['keyTiming'];
        $f = $s['formAnalysis']['typing'];
        $result = ['id' => 'regular-input-timing-v1', 'mode' => 'observe', 'status' => 'unknown'];
        if (
            ($t['version'] ?? null) != 1 || !self::count($t['keydowns'] ?? null, 21, 200)
            || !self::count($b['totalPoints'] ?? null, 1, 1000000) || ($b['pointerHasNonMouseType'] ?? null) !== false
            || !isset($f['inputEvents']) || $f['inputEvents'] != $t['keydowns']
        ) {
            return $result;
        }
        foreach ([$b['touchEvents'] ?? null, $f['pasteEvents'] ?? null, $f['pasteInputs'] ?? null, $f['inputsWithoutKeys'] ?? null, $f['inputsWithoutInputType'] ?? null] as $n) {
            if (!self::number($n) || $n != 0) {
                return $result;
            }
        }
        $a = $t['intervals'];
        $h = $t['holds'];
        if (!self::summary($a, 199) || !self::summary($h, 200) || $a['samples'] != $t['keydowns'] - 1 || $h['samples'] != $t['keydowns']) {
            return $result;
        }
        $result['status'] = $a['variance'] < ($a['mean'] * 0.08) ** 2 && $h['variance'] < ($h['mean'] * 0.08) ** 2 ? 'detected' : 'clear';
        return $result;
    }
}
