export function Brand({ asLink = false, href = "https://xibalba-shield.onrender.com" }) {
  const content = (
    <>
      <img src="/shield-logo.png" alt="Xibalba Shield" />
      <b>Xibalba <i>Shield</i></b>
    </>
  )
  if (asLink) {
    return (
      <a href={href} className="brand brand-link" title="Xibalba Shield on Render" target="_blank" rel="noopener noreferrer">
        {content}
      </a>
    )
  }
  return (
    <div className="brand">
      {content}
    </div>
  )
}
