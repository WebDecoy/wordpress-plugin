<?php

declare(strict_types=1);

namespace WebDecoy\Rules;

/**
 * Firewall rule: refuses requests whose URL is an exploit or a probe for
 * secrets, before WordPress routes them to any code that could be vulnerable.
 *
 * Every pattern targets something no visitor and no well-behaved crawler ever
 * asks for: environment and credential files, version-control metadata,
 * configuration backups and database dumps, phpinfo pages, framework debug
 * endpoints, web shells, PHP in the uploads folder, path traversal, PHP stream
 * wrappers, SQL injection, script injection and command injection in the query
 * string. Patterns were chosen from probe traffic seen across WebDecoy sensors
 * and kept to forms with no ordinary use, so a hit is intent, not a guess.
 *
 * The URL is inspected raw (percent-decoded here, up to twice, so encoded and
 * double-encoded forms match), never after sanitize_text_field(), which strips
 * the very sequences these patterns look for.
 *
 * WordPress plugin only; not part of @webdecoy/node.
 */
final class FirewallRule implements RuleInterface
{
    public const NAME = 'firewall';

    /**
     * Pattern groups. "path" patterns run on the decoded, lower-cased path;
     * "query" patterns on the decoded, lower-cased query string with SQL
     * comments replaced by spaces. Regex bodies use # as the delimiter.
     *
     * @var array<string,array{label:string,target:string,patterns:array<string,string>}>
     */
    public const GROUPS = [
        'secret_files' => [
            'label' => 'Secret and credential files',
            'target' => 'path',
            'patterns' => [
                'env_file' => '(^|/)\.env[^/]*$',
                'vcs_metadata' => '(^|/)\.(git|svn|hg|bzr)(/|$)|(^|/)\.git-credentials$|(^|/)\.gitconfig$',
                'credential_dirs' => '(^|/)\.(aws|ssh|docker|kube|azure|gnupg)/|(^|/)\.config/gcloud/',
                'credential_files' => '(^|/)\.(npmrc|pypirc|s3cfg|netrc|pgpass|my\.cnf|htpasswd|bash_history|bashrc|zshrc|dockerenv|ds_store)$|(^|/)rclone\.conf$|(^|/)\.vscode/sftp\.json$|(^|/)sftp-config\.json$',
                'deploy_config' => '(^|/)\.gitlab-ci\.ya?ml$|(^|/)\.github/workflows/|(^|/)docker-compose\.ya?ml$|(^|/)secrets?\.ya?ml$|(^|/)serverless\.ya?ml$',
                // Root only: plugins ship assets with ordinary names deeper in the tree.
                'cloud_key_json' => '^/(credentials|secrets|service[-_]?account(key)?|serviceaccountkey|gcp[-_]?(credentials|key)|google[-_]credentials|firebase[-_]?(adminsdk|credentials|service[-_]account)[^/]*|application_default_credentials|sa|appsettings|env)\.json$',
            ],
        ],
        'backups_and_logs' => [
            'label' => 'Configuration backups, database dumps and logs',
            'target' => 'path',
            'patterns' => [
                'wp_config' => '(^|/)wp-config[^/]*$',
                'sql_dump' => '\.sql(\.(gz|zip|bz2|xz|7z|tar))?$',
                'site_archive' => '(^|/)(backup|backups|site|www|wordpress|htdocs|public_html|db|database|dump)\.(zip|tar|tar\.gz|tgz|rar|7z)$',
                'debug_log' => '(^|/)wp-content/debug\.log$|(^|/)storage/logs/[^/]*\.log$',
            ],
        ],
        'info_disclosure' => [
            'label' => 'Server information pages',
            'target' => 'path',
            'patterns' => [
                'phpinfo' => '(^|/)(php[-_]?info|_phpinfo|old_phpinfo|info|pi|pinfo|phpversion|php)\.php$|(^|/)_profiler/phpinfo',
                'server_status' => '(^|/)server-(status|info)(\.php)?$',
            ],
        ],
        'exploit_paths' => [
            'label' => 'Web shells and exploit endpoints',
            'target' => 'path',
            'patterns' => [
                'web_shell' => '(^|/)(wso|alfa|alfacgiapi|c99|r57|b374k|xleet|indoxploit|lufix|priv8|webshell|backdoor|this_is_a_new_hello_world|classwithtostring)\.php$|(^|/)(alfa_data|alfacgiapi)(/|$)',
                'repeated_dirs' => '(/[a-z0-9_-]+)\1+/[^/]*\.php$',
                'php_in_uploads' => '(^|/)wp-content/uploads/.*\.(php[0-9]?|phtml|phar|pht)$',
                'framework_debug' => '(^|/)actuator(/|$)|(^|/)_ignition/|(^|/)_profiler(/|$)|(^|/)telescope/requests|(^|/)debug/(vars|pprof)|(^|/)webroot/index\.php/_environment',
                'dev_server_fs' => '(^|/)@(fs|id)/',
                'phpunit_rce' => '(^|/)vendor/phpunit/',
                'device_exploits' => '(^|/)cgi-bin/|(^|/)boaform/|(^|/)hnap1(/|$)',
            ],
        ],
        'path_traversal' => [
            'label' => 'Path traversal, file inclusion and server-side request forgery',
            'target' => 'any',
            'patterns' => [
                // A ../ segment (or the nginx alias form images../), two levels,
                // one aimed at a file, or overlong UTF-8 slashes. A search for
                // "git checkout ../main" or a truncated "title.../" link passes.
                'dot_dot' => '(^|/)[a-z0-9_-]*\.\.(;?/|$)|(\.\.[/\\\\]){2,}|\.\.[/\\\\]+(etc|proc|windows|wp-config|\.env|boot\.ini)|\.\.[/\\\\]+[^&\s]*\.(php|conf|cnf|ini|env|log|sql|ya?ml|json|xml|key|pem)\b|\.\.(\xc0\xaf|\xe0\x80\xaf|\xc1\x9c)',
                'system_files' => '/etc/(passwd|shadow|hosts)|/proc/self/|c:\\\\windows|(^|[/\\\\=])(win|boot)\.ini',
                'stream_wrapper' => '(^|[^a-z])(php|phar|zip|expect|glob|data|file)://',
                'null_byte' => '\x00',
                'cloud_metadata' => '169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|\[fd00:ec2::254\]',
            ],
        ],
        'sql_injection' => [
            'label' => 'SQL injection',
            'target' => 'query',
            'patterns' => [
                'union_select' => '\bunion\s+(all\s+|distinct\s+)?select\b',
                // Needs SQL around it: a search for "sleep (10 tips)" is not an attack.
                'time_delay' => '(\b(and|or|select|if|xor)\b|[\'"\)|&;,=])\s*\(?\s*(sleep|pg_sleep|benchmark)\s*\(\s*\d+(\.\d+)?\s*[,)]|\bwaitfor\s+delay\s*\'',
                'schema_read' => '\binformation_schema\b',
                'error_based' => '\b(extractvalue|updatexml)\s*\(|\bconcat\s*\(\s*0x[0-9a-f]',
                'tautology' => '[\'"]\s*(or|and)\s+[\'"]?(\d+)[\'"]?\s*=\s*[\'"]?\2\b',
                'stacked_query' => ';\s*(drop|truncate)\s+table\b|;\s*(insert\s+into|delete\s+from)\s+[`"\[]?\w+[`"\]]?\s*(\(|values|where|;|$)',
            ],
        ],
        'script_injection' => [
            'label' => 'Script and command injection',
            'target' => 'query',
            'patterns' => [
                'script_tag' => '<\s*(script|iframe)\b|<[a-z]+[^>]*[\s/]on[a-z]+\s*=|javascript\s*:\s*[a-z_$][\w$.]*\s*\(',
                'jndi' => '\$\{\s*(jndi|\$\{|lower:|upper:|env:)',
                'shell_command' => '(;|\|\|?|&&|`|\$\()\s*(wget\s|curl\s|bash\s+-|sh\s+-c|nc\s+-|whoami\b|uname\s+-|cat\s+/etc/)',
                // Code-like arguments only: "operating system(s)" is not a call.
                'php_eval' => '\b(base64_decode|eval|assert|system|passthru|shell_exec|proc_open|popen|file_put_contents)\s*\(\s*[\'"$`]',
            ],
        ],
    ];

    /** @var string */
    private $rawUri;

    /** @var array<string,bool> */
    private $groups;

    /** @var string */
    private $action;

    /** @var bool */
    private $dryRun;

    /**
     * @param array<string,mixed> $config {
     *     @type string   $rawUri  The request URI before any sanitising. Falls back to the context path.
     *     @type string[] $groups  Group keys to apply (default: all).
     *     @type string   $action  DENY (default) or THROTTLE.
     *     @type bool     $dryRun  Record but don't refuse.
     * }
     */
    public function __construct(array $config = [])
    {
        $this->rawUri = isset($config['rawUri']) && is_string($config['rawUri']) ? $config['rawUri'] : '';
        $groups = isset($config['groups']) && is_array($config['groups']) ? $config['groups'] : array_keys(self::GROUPS);
        $this->groups = [];
        foreach ($groups as $group) {
            if (isset(self::GROUPS[$group])) {
                $this->groups[$group] = true;
            }
        }
        $this->action = $config['action'] ?? RuleResult::DENY;
        $this->dryRun = (bool) ($config['dryRun'] ?? false);
    }

    public function getName(): string
    {
        return self::NAME;
    }

    public function evaluate(RuleContext $context): RuleResult
    {
        $uri = $this->rawUri !== '' ? $this->rawUri : $context->path;
        $hit = self::inspect($uri, array_keys($this->groups));
        if ($hit === null) {
            return RuleResult::allow(self::NAME);
        }
        return new RuleResult(
            $this->dryRun ? RuleResult::ALLOW : $this->action,
            self::NAME,
            'Firewall: ' . self::GROUPS[$hit['group']]['label'] . ' (' . $hit['pattern'] . ($hit['where'] === 'query' ? ', in the query string' : '') . ')',
            [
                'path' => $hit['path'],
                'firewall_group' => $hit['group'],
                'firewall_pattern' => $hit['pattern'],
                // Which part matched. The query itself is not recorded: it is
                // attacker-supplied and may carry a visitor's data.
                'firewall_where' => $hit['where'],
                'dryRun' => $this->dryRun,
                'confidence' => 100,
            ]
        );
    }

    /**
     * The first pattern a URI matches, or null. Pure, so it is tested directly.
     *
     * @param string[]|null $groups Group keys to apply; null for all.
     * @return array{group:string,pattern:string,path:string,where:string}|null
     */
    public static function inspect(string $uri, ?array $groups = null): ?array
    {
        [$path, $query] = self::split($uri);
        foreach (self::GROUPS as $group => $config) {
            if ($groups !== null && !in_array($group, $groups, true)) {
                continue;
            }
            $subjects = [];
            if ($config['target'] === 'path' || $config['target'] === 'any') {
                $subjects['path'] = $path;
            }
            if (($config['target'] === 'query' || $config['target'] === 'any') && $query !== '') {
                $subjects['query'] = $query;
            }
            foreach ($config['patterns'] as $id => $pattern) {
                foreach ($subjects as $where => $subject) {
                    if (preg_match('#' . $pattern . '#', $subject) === 1) {
                        return ['group' => $group, 'pattern' => $id, 'path' => self::display_path($path), 'where' => $where];
                    }
                }
            }
        }
        return null;
    }

    /**
     * Decoded, lower-cased path and query. Decoding runs until stable, at most
     * twice, so a double-encoded sequence is seen as what the server would
     * eventually act on without letting a long chain cost unbounded work.
     *
     * @return array{0:string,1:string}
     */
    public static function split(string $uri): array
    {
        $uri = explode('#', $uri, 2)[0];
        $parts = explode('?', $uri, 2);
        $path = self::decode($parts[0], false);
        $path = str_replace('\\', '/', $path);
        $path = (string) preg_replace('#/{2,}#', '/', $path);
        $path = '/' . ltrim($path, '/');
        $query = isset($parts[1]) ? self::decode($parts[1], true) : '';
        // SQL comments split keywords (UNION/**/SELECT); read them as spaces.
        $query = (string) preg_replace('#/\*.*?\*/#s', ' ', $query);
        $query = (string) preg_replace('#\s+#', ' ', $query);
        return [$path, $query];
    }

    private static function decode(string $value, bool $plus): string
    {
        for ($i = 0; $i < 2; $i++) {
            $next = $plus ? urldecode($value) : rawurldecode($value);
            if ($next === $value) {
                break;
            }
            $value = $next;
        }
        return strtolower($value);
    }

    /** The path for the detection record: printable and bounded. */
    private static function display_path(string $path): string
    {
        $path = (string) preg_replace('/[^\x20-\x7e]/', '?', $path);
        return strlen($path) > 200 ? substr($path, 0, 200) : $path;
    }
}
