import { UserOutlined } from '@ant-design/icons';

interface ClientAvatarProps {
  online: boolean;
  /** sm: table rows · md: page headers · lg: portal hero */
  size?: 'sm' | 'md' | 'lg';
}

// The one client glyph used across the panel and the portal: a person icon in
// a rounded tile. The tile carries the connection state — green-tinted while
// online, neutral grey when offline — so it reads at a glance without text.
export default function ClientAvatar({ online, size = 'sm' }: ClientAvatarProps) {
  return (
    <span
      className={`client-avatar client-avatar-${size} ${online ? 'is-online' : 'is-offline'}`}
      aria-hidden
    >
      <UserOutlined />
    </span>
  );
}
